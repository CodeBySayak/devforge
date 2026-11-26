"""Append-only audit log with SHA-256 hash chain + versioned HMAC-SHA-256 integrity.

Design:
─────────────────────────────────────────────────────────────────────────
1. CONTINUOUS HASH CHAIN
   Every entry has:
     • idx: sequential integer index from 0
     • ts: UTC ISO-8601 timestamp
     • request_id: sanitized request identifier
     • actor, asset, decision, rule
     • key_version: active key version when this entry was created
     • prev_hash: SHA-256 of canonical JSON of previous entry (or 64 zeros for idx 0)
     • hmac: HMAC-SHA-256 over entry_core using the audit_key active at creation time.

2. VERSIONED INTEGRITY ACROSS ROTATION
   When keys rotate, historical entries remain verifiable using the rotation
   anchors stored in state["key_rotations"]. verify_log() maps each entry's
   log index to the exact audit_key that signed it. Edits to historical entries
   are detected just as reliably as edits to current entries.
"""

import hashlib
import hmac as hmac_module
import json
import time

_MAX_SECURITY_ALERTS = 100
_BURST_DENIAL_THRESHOLD = 3
_BURST_WINDOW_SECONDS = 60.0


def _canonical(d: dict) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _hmac_entry(audit_key_hex: str, entry_core: dict) -> str:
    if not audit_key_hex:
        raise ValueError("Cannot compute audit entry HMAC: missing active audit key")
    key = bytes.fromhex(audit_key_hex)
    msg = _canonical(entry_core).encode("utf-8")
    return hmac_module.new(key, msg, hashlib.sha256).hexdigest()


def _iso_now() -> str:
    t = time.gmtime()
    return (
        f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d}"
        f"T{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}Z"
    )


def record_security_event(
    state: dict,
    event_type: str,
    actor: str,
    reason: str,
) -> None:
    """Record a lightweight, non-blocking security event into the hash-chained log."""
    log: list = state.setdefault("log", [])
    prev_hash: str = state.get("log_prev_hash", "0" * 64)
    audit_key_hex: str = state.get("audit_key", "")
    key_ver: int = state.get("key_version", 1)
    idx = len(log)

    safe_actor = str(actor)[:64] if actor else "unknown"
    safe_reason = str(reason)[:128]

    entry_core = {
        "idx":         idx,
        "ts":          _iso_now(),
        "type":        "security_alert",
        "event_type":  str(event_type)[:32],
        "actor":       safe_actor,
        "reason":      safe_reason,
        "key_version": key_ver,
        "prev_hash":   prev_hash,
    }

    entry_hmac = _hmac_entry(audit_key_hex, entry_core)
    entry = dict(entry_core)
    entry["hmac"] = entry_hmac

    log.append(entry)
    state["log_prev_hash"] = _sha256(_canonical(entry))
    state["log_len"] = idx + 1

    alerts = state.setdefault("security_alerts", [])
    alert_summary = {
        "idx":        idx,
        "ts":         entry["ts"],
        "event_type": entry["event_type"],
        "actor":      safe_actor,
        "reason":     safe_reason,
    }

    high_priority = {"denied_read_burst", "bad_protected_read_key"}

    if len(alerts) >= _MAX_SECURITY_ALERTS:
        evicted = False
        for i, a in enumerate(alerts):
            if a.get("event_type") not in high_priority:
                alerts.pop(i)
                state["security_alerts_dropped"] = state.get("security_alerts_dropped", 0) + 1
                evicted = True
                break
        if not evicted and entry["event_type"] not in high_priority:
            state["security_alerts_dropped"] = state.get("security_alerts_dropped", 0) + 1
            return
        elif not evicted:
            alerts.pop(0)
            state["security_alerts_dropped"] = state.get("security_alerts_dropped", 0) + 1

    alerts.append(alert_summary)


def check_and_record_denial_burst(state: dict, actor: str) -> None:
    if not actor:
        return
    now = time.time()
    burst_tracker = state.setdefault("_denial_bursts", {})
    actor_record = burst_tracker.setdefault(actor, {"count": 0, "first_ts": now})

    if now - actor_record.get("first_ts", now) > _BURST_WINDOW_SECONDS:
        actor_record["count"] = 1
        actor_record["first_ts"] = now
    else:
        actor_record["count"] += 1

    if actor_record["count"] == _BURST_DENIAL_THRESHOLD:
        record_security_event(
            state,
            event_type="denied_read_burst",
            actor=actor,
            reason=f"Actor exceeded {_BURST_DENIAL_THRESHOLD} denied reads within {_BURST_WINDOW_SECONDS:.0f}s",
        )


def record_decision(
    state: dict,
    request_id: str,
    actor: str,
    asset: str,
    decision: str,
    rule: str,
) -> None:
    """Append a decision entry to the hash-chained audit log."""
    log: list = state.setdefault("log", [])
    prev_hash: str = state.get("log_prev_hash", "0" * 64)
    audit_key_hex: str = state.get("audit_key", "")
    key_ver: int = state.get("key_version", 1)
    idx = len(log)

    entry_core = {
        "idx":         idx,
        "ts":          _iso_now(),
        "request_id":  request_id,
        "actor":       actor,
        "asset":       asset,
        "decision":    decision,
        "rule":        rule,
        "key_version": key_ver,
        "prev_hash":   prev_hash,
    }

    entry_hmac = _hmac_entry(audit_key_hex, entry_core)
    entry = dict(entry_core)
    entry["hmac"] = entry_hmac

    log.append(entry)
    state["log_prev_hash"] = _sha256(_canonical(entry))
    state["log_len"] = idx + 1

    state.setdefault("events", {})[request_id] = {
        "request_id": request_id,
        "decision":   decision,
        "rule":       rule,
        "actor":      actor,
        "asset":      asset,
        "log_idx":    idx,
    }


def lookup_decision(state: dict, request_id: str) -> dict | None:
    return state.get("events", {}).get(request_id)


def _get_key_for_log_idx(state: dict, idx: int) -> str:
    """Determine which audit_key was active when log entry 'idx' was recorded."""
    rotations = state.get("key_rotations", [])
    # Rotations are ordered chronologically
    for rot in rotations:
        if idx < rot["transition_log_idx"]:
            return rot["old_audit_key"]
    # If not before any rotation transition, it used the current key
    return state.get("audit_key", "")


def verify_log(state: dict) -> dict:
    """Walk and verify the continuous hash chain and HMACs across all rotations."""
    log: list = state.get("log", [])
    detects = "edits to any entry, reordering of entries, deletion of middle entries, HMAC forgery"
    cannot_detect = (
        "silent tail truncation without an external anchor; "
        "full rewrite by someone holding the audit_key"
    )

    if not log:
        return {
            "ok": True,
            "entries": 0,
            "first_error": None,
            "detail": "Log is empty — nothing to verify.",
            "detects": detects,
            "cannot_detect": cannot_detect,
        }

    prev_hash = "0" * 64

    for i, entry in enumerate(log):
        # 1. Monotonic index
        if entry.get("idx") != i:
            return {
                "ok": False,
                "entries": len(log),
                "first_error": i,
                "detail": f"idx mismatch: expected {i}, got {entry.get('idx')}",
                "detects": detects,
                "cannot_detect": cannot_detect,
            }

        # 2. Previous hash chain link
        if entry.get("prev_hash") != prev_hash:
            return {
                "ok": False,
                "entries": len(log),
                "first_error": i,
                "detail": f"prev_hash mismatch at idx {i}: expected {prev_hash[:16]}…, got {str(entry.get('prev_hash',''))[:16]}…",
                "detects": detects,
                "cannot_detect": cannot_detect,
            }

        # 3. HMAC check using the key active at entry creation
        stored_hmac = entry.get("hmac", "")
        entry_core = {k: v for k, v in entry.items() if k != "hmac"}
        key_hex = _get_key_for_log_idx(state, i)
        expected_hmac = _hmac_entry(key_hex, entry_core)

        if not hmac_module.compare_digest(stored_hmac, expected_hmac):
            return {
                "ok": False,
                "entries": len(log),
                "first_error": i,
                "detail": f"HMAC mismatch at idx {i}",
                "detects": detects,
                "cannot_detect": cannot_detect,
            }

        # Advance rolling hash
        prev_hash = _sha256(_canonical(entry))

    return {
        "ok": True,
        "entries": len(log),
        "first_error": None,
        "detail": f"All {len(log)} entries verified — hash chain and HMACs intact across all key epochs.",
        "detects": detects,
        "cannot_detect": cannot_detect,
    }
