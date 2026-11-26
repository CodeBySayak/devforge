"""Backup and restore with independent key verification (Goal 4).

Design:
─────────────────────────────────────────────────────────────────────────
1. INDEPENDENT VERIFICATION KEY
   The verification key (HMAC key) MUST NOT be stored inside the backup it
   authenticates. If an attacker could rewrite the backup and substitute the key,
   the HMAC provides zero authenticity.
   
   The verification key is derived or supplied OUTSIDE the backup file:
   • Explicit key passed to create_backup / restore_backup.
   • Or BACKUP_VERIFICATION_KEY env var.
   • No deterministic/static fallback exists; missing key causes a hard failure.
   The state inside the backup does NOT contain the backup verification key.
   
2. NO SILENT SKIPPING
   Restore strictly refuses to restore if the verification key is missing or invalid.
   We NEVER silently skip HMAC verification or return unverified state.

3. TAMPER DETECTION
   Any modification to the state, checksum, or HMAC is immediately detected
   and refused with a descriptive security error.
"""

import hashlib
import hmac as hmac_module
import json
import os
import secrets
import time
from pathlib import Path


def _canonical(d: dict) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_backup_hmac(verification_key_bytes: bytes, sha256_hex: str) -> str:
    """HMAC-SHA-256 over state digest using an independent external key."""
    if not verification_key_bytes:
        raise ValueError("Backup verification key cannot be empty")
    return hmac_module.new(verification_key_bytes, sha256_hex.encode("utf-8"), hashlib.sha256).hexdigest()


def resolve_verification_key(verification_key: bytes | str | None = None) -> bytes:
    """Resolve verification key from explicit argument or BACKUP_VERIFICATION_KEY env var.
    
    Refuses with ValueError if no key is provided. NEVER uses a static fallback.
    """
    if verification_key is not None:
        if isinstance(verification_key, str):
            try:
                return bytes.fromhex(verification_key)
            except ValueError:
                return verification_key.encode("utf-8")
        elif isinstance(verification_key, (bytes, bytearray)):
            if not verification_key:
                raise ValueError("Backup verification key cannot be empty")
            return bytes(verification_key)
        else:
            raise TypeError(f"Invalid verification_key type: {type(verification_key).__name__}")

    env_key = os.environ.get("BACKUP_VERIFICATION_KEY")
    if env_key:
        try:
            return bytes.fromhex(env_key)
        except ValueError:
            return env_key.encode("utf-8")

    raise ValueError("Missing backup verification key: must pass verification_key or set BACKUP_VERIFICATION_KEY")


def create_backup(state: dict, backup_path: str, verification_key: bytes | str | None = None) -> dict:
    """Write an independently authenticated backup of state to backup_path.

    Returns {"backup_id": ..., "sha256": ..., "path": ...}.
    Fails closed if verification_key is missing.
    """
    ver_key_bytes = resolve_verification_key(verification_key)

    backup_id = f"bk-{int(time.time())}-{secrets.token_hex(6)}"
    state_to_backup = dict(state)
    
    state_canonical = _canonical(state_to_backup)
    sha256_hex = _sha256(state_canonical)
    hmac_hex = compute_backup_hmac(ver_key_bytes, sha256_hex)

    backup = {
        "backup_id": backup_id,
        "sha256": sha256_hex,
        "hmac": hmac_hex,
        "state": state_to_backup,
    }

    path = Path(backup_path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    encoded = json.dumps(backup, separators=(",", ":"), ensure_ascii=False)
    with open(path, "w", encoding="utf-8") as f:
        f.write(encoded)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass

    return {
        "backup_id": backup_id,
        "sha256": sha256_hex,
        "path": str(path),
    }


def restore_backup(
    backup_path: str,
    verification_key: bytes | str | None = None,
    current_state: dict | None = None,
) -> tuple[dict | None, str]:
    """Load, verify, and anti-rollback check a backup file against an independent verification key.

    Returns (state_dict, error_message).
    Refuses restore if key is missing, invalid, data has been altered, or anti-rollback fails.
    NEVER silently skips authentication.
    """
    try:
        ver_key_bytes = resolve_verification_key(verification_key)
    except ValueError as e:
        return None, f"Restore refused: {e}"

    path = Path(backup_path)
    if not path.exists():
        return None, f"Backup file not found: {backup_path}"

    try:
        raw = path.read_bytes()
        backup = json.loads(raw)
    except Exception as e:
        return None, f"Cannot parse backup file: {type(e).__name__}"

    if not isinstance(backup, dict):
        return None, "Backup file is not a JSON object"

    state = backup.get("state")
    stored_sha256 = backup.get("sha256", "")
    stored_hmac   = backup.get("hmac", "")

    if not isinstance(state, dict):
        return None, "Backup does not contain a valid state dict"

    # Step 1: Verify SHA-256 digest of state payload
    state_canonical = _canonical(state)
    computed_sha256 = _sha256(state_canonical)
    if not hmac_module.compare_digest(computed_sha256, stored_sha256):
        return None, (
            f"SHA-256 mismatch — backup state has been modified. "
            f"Expected {computed_sha256[:16]}…, stored {stored_sha256[:16]}…"
        )

    # Step 2: Verify HMAC with independent external verification key
    if not stored_hmac:
        return None, "Restore refused: backup is missing HMAC authentication tag"

    try:
        computed_hmac = compute_backup_hmac(ver_key_bytes, computed_sha256)
    except Exception as e:
        return None, f"Failed to compute verification HMAC: {e}"

    if not hmac_module.compare_digest(computed_hmac, stored_hmac):
        return None, "HMAC verification failed — backup authentication key mismatch or tampered payload"

    # Step 3: Anti-rollback protection & Divergent History Reconciliation
    # If current_state is provided (e.g. restoring over an active system), an older backup
    # must NEVER:
    #   1. Re-enable an identity that has subsequently been revoked (disabled).
    #   2. Roll back the active key_version or lower key_cutoff.
    #   3. Revert or overwrite the active audit_key.
    #   4. Reconcile contradictory or divergent audit histories where logs fork from a common prefix.
    #   5. Reduce the sequence / security epoch number.
    if current_state:
        current_seq = current_state.get("seq", 0)
        backup_seq = state.get("seq", 0)
        current_cutoff = current_state.get("key_cutoff", 0)
        backup_cutoff = state.get("key_cutoff", 0)
        current_ver = current_state.get("key_version", 1)
        backup_ver = state.get("key_version", 1)

        curr_log = current_state.get("log", [])
        bak_log = state.get("log", [])

        # Check for divergent audit history (forked chain):
        # The common prefix must match entry for entry. If there is a fork/divergence, refuse restore!
        min_len = min(len(curr_log), len(bak_log))
        for i in range(min_len):
            if curr_log[i].get("prev_hash") != bak_log[i].get("prev_hash") or curr_log[i].get("hmac") != bak_log[i].get("hmac"):
                return None, f"Divergent audit history detected at index {i}: cannot reconcile forked audit chains"

        # Merge & preserve revoked identities so recovery NEVER re-enables revoked actors
        current_disabled = set(current_state.get("disabled", []))
        backup_disabled = set(state.get("disabled", []))
        state["disabled"] = sorted(list(current_disabled | backup_disabled))

        # Preserve highest key cutoff and active key version to prevent key resurrection
        if backup_cutoff < current_cutoff:
            state["key_cutoff"] = current_cutoff
        if backup_ver < current_ver:
            state["key_version"] = current_ver

        # Preserve active audit_key if current state is newer or has rotated
        if current_ver >= backup_ver and current_state.get("audit_key"):
            state["audit_key"] = current_state["audit_key"]

        # The replication key is stable across audit-key rotations. Never let an
        # older backup replace the active cluster key or rewind the journal epoch.
        if current_state.get("replication_key"):
            state["replication_key"] = current_state["replication_key"]
        state["replication_epoch"] = max(
            current_state.get("replication_epoch", 1),
            state.get("replication_epoch", 1),
        )

        # Preserve all rotation history anchors
        current_rotations = {r["to_version"]: r for r in current_state.get("key_rotations", [])}
        for r in state.get("key_rotations", []):
            if r["to_version"] not in current_rotations:
                current_rotations[r["to_version"]] = r
        state["key_rotations"] = sorted(current_rotations.values(), key=lambda x: x["to_version"])

        # Preserve audit log, log_len, and log_prev_hash (keep longer non-divergent branch)
        if len(curr_log) >= len(bak_log):
            state["log"] = list(curr_log)
            state["log_len"] = len(curr_log)
            state["log_prev_hash"] = current_state.get("log_prev_hash", "0" * 64)
        else:
            state["log_len"] = len(bak_log)

        # Merge & preserve decision events
        merged_events = dict(state.get("events", {}))
        merged_events.update(current_state.get("events", {}))
        state["events"] = merged_events

        # Merge & preserve security alerts and drop counter
        curr_alerts = current_state.get("security_alerts", [])
        bak_alerts = state.get("security_alerts", [])
        seen_alerts = {(a.get("idx"), a.get("event_type"), a.get("actor")): a for a in bak_alerts}
        for a in curr_alerts:
            seen_alerts[(a.get("idx"), a.get("event_type"), a.get("actor"))] = a
        state["security_alerts"] = list(seen_alerts.values())[:100]
        state["security_alerts_dropped"] = max(
            state.get("security_alerts_dropped", 0),
            current_state.get("security_alerts_dropped", 0),
        )

        # Preserve monotonic sequence counter
        state["seq"] = max(current_seq, backup_seq) + 1

    return state, ""
