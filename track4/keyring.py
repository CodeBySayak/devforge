"""Versioned key ring for key rotation (Goal 1).

Design:
─────────────────────────────────────────────────────────────────────────
1. KEY ROTATION & SEGMENT ANCHORS
   When keys are rotated:
   • The active key version increments: state["key_version"] += 1.
   • The cutoff is updated: state["key_cutoff"] = old_version.
   • A rotation anchor entry is recorded into state["key_rotations"].
     Each entry in key_rotations tracks:
       {
         "from_version": old_version,
         "to_version": new_version,
         "transition_log_idx": idx_of_first_new_entry,
         "anchor_prev_hash": prev_hash_at_rotation,
         "old_audit_key": hex of old key,
         "new_audit_key": hex of new key
       }
   • This allows verify_log() to verify the entire history across arbitrary
     numbers of rotations: historical entries are verified with the key and
     chain anchor valid at their creation epoch.
"""

import hashlib
import hmac as hmac_module


def current_version(state: dict) -> int:
    """Return the active key version (default 1)."""
    return state.get("key_version", 1)


def cutoff_version(state: dict) -> int:
    """Return the cutoff: versions <= this are rejected (default 0 = none rejected)."""
    return state.get("key_cutoff", 0)


def is_version_valid(state: dict, version: object) -> bool:
    """Return True if and only if 'version' is an integer matching the active key version
    and strictly greater than the cutoff version.
    
    Rejects:
    - versions at or below cutoff
    - unknown future versions (> current_version)
    - non-integers, booleans (bool is a subclass of int in Python), floats, None
    """
    if isinstance(version, bool) or not isinstance(version, int):
        return False
    active = current_version(state)
    cutoff = cutoff_version(state)
    # Must be > cutoff and exactly active version (no future versions)
    return cutoff < version <= active


def derive_initial_audit_key(key_material: str | None, version: int = 1) -> bytes:
    """Derive a 32-byte HMAC key from key_material + version label.

    Requires non-empty key_material. If none provided, raises ValueError.
    """
    if not key_material:
        raise ValueError("Cannot derive audit key: key_material is required and cannot be empty")
    raw = key_material.encode("utf-8")
    label = f"hmac-audit-key-v{version}".encode("utf-8")
    return hmac_module.new(raw, label, hashlib.sha256).digest()


def rotate(state: dict) -> dict:
    """Bump the key version; set cutoff to old version; record rotation anchor.

    Mutates state in-place and returns it.
    """
    old_version = current_version(state)
    new_version = old_version + 1

    state["key_cutoff"] = old_version
    state["key_version"] = new_version

    old_key_hex = state.get("audit_key")
    if not old_key_hex:
        raise ValueError("Cannot rotate key: state is not initialized or missing active audit key")
    old_key = bytes.fromhex(old_key_hex)

    label = f"rotation-v{new_version}".encode("utf-8")
    new_key = hmac_module.new(old_key, label, hashlib.sha256).digest()
    new_key_hex = new_key.hex()

    log = state.get("log", [])
    current_log_idx = len(log)
    current_prev_hash = state.get("log_prev_hash", "0" * 64)

    # Record rotation history anchor
    rotations = state.setdefault("key_rotations", [])
    rotations.append({
        "from_version": old_version,
        "to_version": new_version,
        "transition_log_idx": current_log_idx,
        "anchor_prev_hash": current_prev_hash,
        "old_audit_key": old_key_hex,
        "new_audit_key": new_key_hex,
    })

    # Update active key
    state["audit_key"] = new_key_hex

    # The chain prev_hash continues seamlessly from the previous entry!
    # (Do NOT arbitrarily wipe log_prev_hash so the cryptographic chain stays contiguous).

    return state
