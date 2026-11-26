"""Authenticated multi-node revocation journal (local simulation).

The journal is a local, append-only simulation, not a distributed consensus
protocol. Records are authenticated with a stable cluster key generated at
initial setup and retained in the protected state file. Every reader validates
the *entire* journal from epoch 1 before applying new records. Any malformed,
truncated, unauthenticated, duplicated, or out-of-sequence record causes the
replica to fail closed.

The local state file is part of the trust boundary: an attacker able to read
and rewrite the complete state file can also obtain the replication key. This
module protects journal integrity against journal-only tampering, not against a
full compromise of the state directory or the process account.
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

_REPL_LOG = "replication_log.jsonl"
_NODE_PREFIX = "node_"
_HEX_HMAC_RE = re.compile(r"^[0-9a-f]{64}$")
_REQUIRED_FIELDS = {"epoch", "actor", "ts", "hmac"}


class ReplicationJournalError(ValueError):
    """Raised when the replication journal cannot be trusted."""


def _state_root() -> Path:
    base = os.environ.get("TRACK4_STATE_DIR") or tempfile.gettempdir()
    root = Path(base) / "track4_state"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def _repl_log_path() -> Path:
    return _state_root() / _REPL_LOG


def _repl_lock_path() -> Path:
    return _state_root() / "repl.lock"


def _node_dir(node_id: int) -> Path:
    d = _state_root() / f"{_NODE_PREFIX}{node_id}"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def _node_state_path(node_id: int) -> Path:
    return _node_dir(node_id) / "state.json"


def _node_lock_path(node_id: int) -> Path:
    return _node_dir(node_id) / "state.lock"


def _get_cluster_replication_key(primary_state: dict | None = None) -> bytes:
    """Get the stable replication key; never derive it from the rotating audit key."""
    if primary_state is None:
        from track4 import store
        primary_state = store.get_state_or_empty()
    key_hex = primary_state.get("replication_key") if isinstance(primary_state, dict) else None
    if not isinstance(key_hex, str):
        raise ReplicationJournalError(
            "Replication key is missing; reinitialize or perform an authenticated migration"
        )
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise ReplicationJournalError("Replication key is malformed") from exc
    if len(key) != 32:
        raise ReplicationJournalError("Replication key must be exactly 32 bytes")
    return key


def _record_mac_input(epoch: int, actor: str, ts: float) -> bytes:
    # Canonical JSON avoids ambiguous delimiter-based encodings.
    payload = {"epoch": epoch, "actor": actor, "ts": float(f"{ts:.6f}")}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_record_hmac(key: bytes, epoch: int, actor: str, ts: float) -> str:
    return hmac.new(key, _record_mac_input(epoch, actor, ts), hashlib.sha256).hexdigest()


def _validate_record_shape(record: Any, expected_epoch: int) -> dict:
    if not isinstance(record, dict) or set(record) != _REQUIRED_FIELDS:
        raise ReplicationJournalError(f"Malformed replication record at epoch {expected_epoch}: invalid fields")
    epoch = record.get("epoch")
    actor = record.get("actor")
    ts = record.get("ts")
    mac = record.get("hmac")
    if type(epoch) is not int or epoch != expected_epoch or epoch < 1:
        raise ReplicationJournalError(
            f"Replication epoch sequence error: expected {expected_epoch}, got {epoch!r}"
        )
    if not isinstance(actor, str) or not actor or len(actor) > 256 or "\x00" in actor:
        raise ReplicationJournalError(f"Malformed actor in replication epoch {expected_epoch}")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(float(ts)) or float(ts) <= 0:
        raise ReplicationJournalError(f"Malformed timestamp in replication epoch {expected_epoch}")
    if not isinstance(mac, str) or not _HEX_HMAC_RE.fullmatch(mac):
        raise ReplicationJournalError(f"Malformed HMAC in replication epoch {expected_epoch}")
    return record


def _read_repl_log_unlocked(key: bytes) -> list[dict]:
    path = _repl_log_path()
    if not path.exists():
        return []
    records: list[dict] = []
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ReplicationJournalError(f"Cannot read replication journal: {type(exc).__name__}") from exc
    if raw and not raw.endswith(b"\n"):
        raise ReplicationJournalError("Truncated replication journal: final record is not newline-terminated")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReplicationJournalError("Replication journal is not valid UTF-8") from exc
    if not decoded:
        return records
    for line_no, line in enumerate(decoded.splitlines(), start=1):
        if not line.strip():
            raise ReplicationJournalError(f"Empty replication journal line at {line_no}")
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ReplicationJournalError(f"Malformed JSON at replication journal line {line_no}") from exc
        record = _validate_record_shape(item, expected_epoch=len(records) + 1)
        expected = _compute_record_hmac(key, record["epoch"], record["actor"], float(record["ts"]))
        if not hmac.compare_digest(record["hmac"], expected):
            raise ReplicationJournalError(f"HMAC authentication failed at replication epoch {record['epoch']}")
        records.append(record)
    return records


def _read_repl_log(repl_key: bytes | None = None) -> list[dict]:
    """Read and authenticate the complete journal under a shared file lock."""
    key = repl_key or _get_cluster_replication_key()
    lock_path = _repl_lock_path()
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_SH)
        try:
            return _read_repl_log_unlocked(key)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _append_revocation(actor: str, epoch: int, key: bytes) -> None:
    """Append one record only when epoch is exactly the next committed epoch."""
    if not isinstance(actor, str) or not actor or len(actor) > 256 or "\x00" in actor:
        raise ReplicationJournalError("Invalid actor for replication record")
    if type(epoch) is not int or epoch < 1:
        raise ReplicationJournalError("Invalid replication epoch")
    lock_path = _repl_lock_path()
    log_path = _repl_log_path()
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            existing = _read_repl_log_unlocked(key)
            expected_epoch = len(existing) + 1
            if epoch != expected_epoch:
                raise ReplicationJournalError(
                    f"Primary replication epoch mismatch: expected {expected_epoch}, got {epoch}"
                )
            ts = time.monotonic_ns() / 1_000_000
            mac = _compute_record_hmac(key, epoch, actor, ts)
            record = {"epoch": epoch, "actor": actor, "ts": ts, "hmac": mac}
            encoded = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
            with open(log_path, "a", encoding="utf-8") as out:
                out.write(encoded + "\n")
                out.flush()
                os.fsync(out.fileno())
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _mark_node_unhealthy(node_state: dict, reason: str) -> None:
    node_state["unhealthy"] = True
    node_state["unhealthy_reason"] = reason[:240]


def _read_node_state_unlocked(state_path: Path, node_id: int) -> dict | None:
    if not state_path.exists():
        return None
    try:
        value = json.loads(state_path.read_bytes())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ReplicationJournalError(f"Cannot load replica state {node_id}: {type(exc).__name__}") from exc
    if not isinstance(value, dict):
        raise ReplicationJournalError(f"Replica state {node_id} is not a JSON object")
    return value


def _write_node_state_unlocked(state_path: Path, state: dict) -> None:
    tmp_path = state_path.with_suffix(".tmp")
    encoded = json.dumps(state, separators=(",", ":"), ensure_ascii=False)
    with open(tmp_path, "w", encoding="utf-8") as out:
        out.write(encoded)
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp_path, state_path)
    try:
        os.chmod(state_path, 0o600)
    except OSError:
        pass


@contextmanager
def _node_transaction(node_id: int):
    """Hold the replica lock across the complete read/modify/write cycle."""
    state_path = _node_state_path(node_id)
    lock_path = _node_lock_path(node_id)
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            node_state = _read_node_state_unlocked(state_path, node_id)
            if node_state is None:
                node_state = {}
            yield node_state
            if node_state:
                _write_node_state_unlocked(state_path, node_state)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _load_node_state(node_id: int) -> dict | None:
    state_path = _node_state_path(node_id)
    lock_path = _node_lock_path(node_id)
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_SH)
        try:
            return _read_node_state_unlocked(state_path, node_id)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _save_node_state(node_id: int, state: dict) -> None:
    state_path = _node_state_path(node_id)
    lock_path = _node_lock_path(node_id)
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            _write_node_state_unlocked(state_path, state)
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def _apply_pending_records(node_state: dict, records: list[dict], repl_key: bytes) -> tuple[bool, str]:
    """Authenticate from genesis, verify the replica checkpoint, then apply suffix."""
    if node_state.get("unhealthy"):
        return False, str(node_state.get("unhealthy_reason", "Replica is unhealthy"))
    last_epoch = node_state.get("node_last_epoch", 0)
    if type(last_epoch) is not int or last_epoch < 0:
        _mark_node_unhealthy(node_state, "Invalid local node_last_epoch")
        return False, node_state["unhealthy_reason"]
    if last_epoch > len(records):
        _mark_node_unhealthy(node_state, "Replica checkpoint is ahead of authenticated journal")
        return False, node_state["unhealthy_reason"]

    # Validate the *entire* sequence, including entries already applied. Never
    # skip authentication merely because an epoch is <= the local checkpoint.
    for index, rec in enumerate(records, start=1):
        try:
            record = _validate_record_shape(rec, expected_epoch=index)
            expected = _compute_record_hmac(repl_key, index, record["actor"], float(record["ts"]))
        except (ReplicationJournalError, TypeError, ValueError) as exc:
            _mark_node_unhealthy(node_state, str(exc))
            return False, node_state["unhealthy_reason"]
        if not isinstance(record.get("hmac"), str) or not hmac.compare_digest(record["hmac"], expected):
            _mark_node_unhealthy(node_state, f"HMAC authentication failed at replication epoch {index}")
            return False, node_state["unhealthy_reason"]

    if last_epoch > 0:
        expected_checkpoint = records[last_epoch - 1]["hmac"]
        actual_checkpoint = node_state.get("node_last_hmac")
        if not isinstance(actual_checkpoint, str) or not hmac.compare_digest(actual_checkpoint, expected_checkpoint):
            _mark_node_unhealthy(node_state, "Replica checkpoint does not match authenticated journal prefix")
            return False, node_state["unhealthy_reason"]

    disabled = node_state.setdefault("disabled", [])
    if not isinstance(disabled, list):
        _mark_node_unhealthy(node_state, "Replica disabled field is malformed")
        return False, node_state["unhealthy_reason"]
    for rec in records[last_epoch:]:
        actor = rec["actor"]
        if actor not in disabled:
            disabled.append(actor)
        node_state["node_last_epoch"] = rec["epoch"]
        node_state["node_last_hmac"] = rec["hmac"]
    return True, ""


def _poison_all_replicas(primary_state: dict, reason: str, n_nodes: int) -> None:
    for node_id in range(n_nodes):
        try:
            with _node_transaction(node_id) as node_state:
                if not node_state:
                    node_state.update(primary_state)
                    node_state["node_id"] = node_id
                    node_state["node_last_epoch"] = 0
                _mark_node_unhealthy(node_state, reason)
                # Assigning the mapping back is unnecessary: dictionaries are mutable.
        except ReplicationJournalError:
            # If the replica state itself is unreadable, overwrite it with a
            # minimal unhealthy marker so it cannot be used to grant access.
            _save_node_state(node_id, {
                "node_id": node_id,
                "node_last_epoch": 0,
                "disabled": list(primary_state.get("disabled", [])),
                "owners": dict(primary_state.get("owners", {})),
                "unhealthy": True,
                "unhealthy_reason": reason[:240],
            })


def propagate_revocation(actor: str, primary_state: dict, n_nodes: int = 3) -> dict:
    """Append and propagate one revocation; errors are surfaced per replica."""
    repl_key = _get_cluster_replication_key(primary_state)
    epoch = primary_state.get("replication_epoch", 1)
    if type(epoch) is not int or epoch < 1:
        raise ReplicationJournalError("Primary replication_epoch is invalid")
    try:
        _append_revocation(actor, epoch, repl_key)
        primary_state["replication_epoch"] = epoch + 1
        records = _read_repl_log(repl_key)
    except ReplicationJournalError as exc:
        _poison_all_replicas(primary_state, f"Replication journal rejected: {exc}", n_nodes)
        raise

    timing: dict[int, float] = {}
    errors: dict[int, str] = {}
    updated = 0
    t_start = time.monotonic_ns()

    for node_id in range(n_nodes):
        try:
            with _node_transaction(node_id) as node_state:
                if not node_state:
                    node_state.update(primary_state)
                    node_state["node_id"] = node_id
                    node_state["node_last_epoch"] = 0
                    node_state.pop("node_last_hmac", None)
                    node_state["unhealthy"] = False
                    node_state.pop("unhealthy_reason", None)
                ok, error = _apply_pending_records(node_state, records, repl_key)
                if not ok:
                    errors[node_id] = error
                else:
                    updated += 1
        except ReplicationJournalError as exc:
            errors[node_id] = str(exc)
            _save_node_state(node_id, {
                "node_id": node_id,
                "node_last_epoch": 0,
                "disabled": list(primary_state.get("disabled", [])),
                "owners": dict(primary_state.get("owners", {})),
                "unhealthy": True,
                "unhealthy_reason": str(exc)[:240],
            })
        timing[node_id] = (time.monotonic_ns() - t_start) / 1_000_000

    result = {
        "nodes_updated": updated,
        "nodes_total": n_nodes,
        "timing_ms": timing,
        "max_propagation_ms": max(timing.values()) if timing else 0.0,
        "clock_source": "time.monotonic_ns()",
        "clock_uncertainty_note": "Local monotonic clock; this is a simulation, not cross-host latency",
    }
    if errors:
        result["errors"] = errors
    return result


def check_node_access(node_id: int, actor: str, asset: str) -> str:
    """Fail-closed access decision for a simulated replica.

    Lock order is primary store -> replica node -> replication journal. Read the
    primary snapshot and replication key before taking the node lock; this avoids
    a lock inversion with revoke, which holds the primary transaction while it
    updates replica state.
    """
    try:
        from track4 import store
        primary_snapshot = store.get_state_or_empty()
        if not primary_snapshot:
            return "deny"
        repl_key = _get_cluster_replication_key(primary_snapshot)
    except Exception:
        return "deny"

    try:
        with _node_transaction(node_id) as node_state:
            if not node_state:
                node_state.update(primary_snapshot)
                node_state["node_id"] = node_id
                node_state["node_last_epoch"] = 0
                node_state.pop("node_last_hmac", None)
                node_state["unhealthy"] = False

            if node_state.get("unhealthy"):
                return "deny"
            try:
                records = _read_repl_log(repl_key)
                ok, error = _apply_pending_records(node_state, records, repl_key)
                if not ok:
                    return "deny"
            except Exception as exc:
                _mark_node_unhealthy(
                    node_state,
                    f"Replication reconciliation exception: {type(exc).__name__}",
                )
                return "deny"

            if actor in node_state.get("disabled", []):
                return "deny"
            owners = node_state.get("owners", {})
            if not isinstance(owners, dict) or owners.get(asset) != actor:
                return "deny"
            return "allow"
    except ReplicationJournalError:
        return "deny"


def reconcile_node(node_id: int, primary_state: dict) -> None:
    """Rebuild a replica checkpoint only from a fully verified journal and primary state."""
    repl_key = _get_cluster_replication_key(primary_state)
    records = _read_repl_log(repl_key)
    expected_primary_epoch = primary_state.get("replication_epoch", 1)
    if type(expected_primary_epoch) is not int or expected_primary_epoch != len(records) + 1:
        raise ReplicationJournalError(
            "Cannot reconcile: primary epoch does not match the authenticated journal"
        )
    node_state = dict(primary_state)
    node_state["node_id"] = node_id
    node_state["unhealthy"] = False
    node_state.pop("unhealthy_reason", None)
    node_state["node_last_epoch"] = len(records)
    if records:
        node_state["node_last_hmac"] = records[-1]["hmac"]
    else:
        node_state.pop("node_last_hmac", None)
    with _node_transaction(node_id) as existing:
        # This is an explicit operator recovery from the trusted primary plus a
        # fully authenticated journal. Do not trust a poisoned local checkpoint.
        existing.clear()
        existing.update(node_state)


def _mono_ms() -> float:
    return time.monotonic_ns() / 1_000_000
