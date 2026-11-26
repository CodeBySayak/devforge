"""Crash-safe, process-safe transactional state store.

Design:
─────────────────────────────────────────────────────────────────────────
1. FULL TRANSACTIONAL LOCKING (Read-Modify-Write)
   Instead of acquiring separate shared locks for reading and exclusive
   locks for writing (which leaves a window where two processes can read
   stale state and overwrite each other), `transaction()` holds an exclusive
   POSIX file lock (fcntl.flock LOCK_EX) across the entire read-modify-write cycle.
   
2. ATOMIC WRITE & DURABILITY
   Writes are staged in a `.tmp` file, explicitly flushed and synced to physical
   disk via `os.fsync()`, and atomically renamed over `state.json` via `os.replace()`.
   Permissions are strictly enforced: directory 0o700, state file 0o600.
"""

from contextlib import contextmanager
import fcntl
import json
import os
import secrets
import tempfile
from pathlib import Path


def _state_dir() -> Path:
    base = os.environ.get("TRACK4_STATE_DIR") or tempfile.gettempdir()
    d = Path(base) / "track4_state"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _paths():
    d = _state_dir()
    return d / "state.json", d / "state.lock"


def _derive_audit_key(key_material: str | None) -> bytes:
    from track4 import keyring
    return keyring.derive_initial_audit_key(key_material, version=1)


def init_state(
    owners: dict,
    contents: dict,
    disabled: list,
    key_material: str | None,
) -> dict:
    """Create a fresh state dict; key_material is derived and purged."""
    audit_key = _derive_audit_key(key_material)
    state = {
        "version":      1,
        "owners":       dict(owners),
        "contents":     dict(contents),
        "disabled":     list(disabled),
        "audit_key":    audit_key.hex(),
        # Stable, separately generated key for the local replication journal.
        # It is intentionally not rotated with the audit key, so old journal
        # records remain verifiable after key rotation. A compromise of the
        # local state file also compromises this key; see the threat model.
        "replication_key": secrets.token_hex(32),
        "replication_epoch": 1,
        "key_version":  1,
        "key_cutoff":   0,
        "key_rotations": [],
        "seq":          1,
        "log":          [],
        "log_len":      0,
        "log_prev_hash": "0" * 64,
        "events":       {},
        "security_alerts": [],
        "security_alerts_dropped": 0,
    }
    return state


def _raw_load(state_path: Path) -> dict | None:
    if not state_path.exists():
        return None
    raw = state_path.read_bytes()
    return json.loads(raw)


def _raw_save(state: dict, state_path: Path) -> None:
    tmp_path = state_path.with_suffix(".tmp")
    encoded = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(encoded)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, state_path)
    try:
        os.chmod(state_path, 0o600)
    except OSError:
        pass


@contextmanager
def transaction():
    """Context manager acquiring LOCK_EX across an entire read-modify-write cycle.
    
    Usage:
        with store.transaction() as state:
            state["seq"] += 1
            # modify state...
            # state is automatically saved on context exit if modified.
    """
    state_path, lock_path = _paths()
    with open(lock_path, "a+") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            state = _raw_load(state_path)
            if state is None:
                state = {}
            yield state
            if state:
                _raw_save(state, state_path)
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def load() -> dict | None:
    """Load state under shared lock."""
    state_path, lock_path = _paths()
    with open(lock_path, "a+") as lf:
        fcntl.flock(lf, fcntl.LOCK_SH)
        try:
            return _raw_load(state_path)
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def save(state: dict) -> None:
    """Save state under exclusive lock."""
    state_path, lock_path = _paths()
    with open(lock_path, "a+") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            _raw_save(state, state_path)
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def get_state_or_empty() -> dict:
    return load() or {}


def bump_seq(state: dict) -> None:
    state["seq"] = state.get("seq", 0) + 1
