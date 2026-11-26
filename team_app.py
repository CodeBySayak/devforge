"""team_app.py — central dispatch for all adapter operations with transactional consistency."""

import secrets
import sys
from track4 import auditlog, keyring, nodes, policy, protected, store, validation


def _stderr(msg: str) -> None:
    """Write a short diagnostic to stderr only — never stdout."""
    print(f"[track4] {msg}", file=sys.stderr)


def _check_key_version(state: dict, req: dict) -> dict | None:
    """Enforce key-version validation policy consistently across all protected operations.

    Rules for explicitly supplied key_version:
    1. Reject non-integer types, booleans, floats, or malformed strings.
    2. Reject key_version <= cutoff_version (revoked key version).
    3. Reject key_version > current_version (unknown future version).
    4. Accept key_version == current_version.

    If key_version is omitted:
    Allow baseline request to proceed (adapter contract compatibility).
    Note: When key_version is omitted, the adapter interface cannot authenticate
    whether the caller possessed an old or current credential.
    """
    if "key_version" in req:
        kv = req["key_version"]
        if isinstance(kv, bool) or not isinstance(kv, int):
            if isinstance(kv, str):
                try:
                    kv = int(kv)
                except (ValueError, TypeError):
                    return {"error": "invalid_key_version"}
            else:
                return {"error": "invalid_key_version"}

        if not keyring.is_version_valid(state, kv):
            return {
                "error":           "key_revoked",
                "current_version": keyring.current_version(state),
                "cutoff":          keyring.cutoff_version(state),
            }
    return None


def _handle_setup(req: dict) -> dict:
    """Provision initial security state. One-time operation per state directory.
    
    If state is already initialized, refuses to overwrite so setup cannot be used
    to resurrect revoked identities or reset sequence counters.
    """
    try:
        fields = validation.validate_setup(req)
    except ValueError as e:
        return {"error": str(e)}

    with store.transaction() as state:
        if state.get("audit_key") or state.get("version"):
            # Already initialized: fail closed to prevent state reset attack
            return {"error": "state_already_initialized"}

        owners       = fields["owners"]
        contents     = fields["contents"]
        disabled     = fields["disabled"]
        key_material = fields.get("key_material")

        new_state = store.init_state(owners, contents, disabled, key_material)
        state.clear()
        state.update(new_state)

    return {"ready": True}


def _handle_read(req: dict) -> dict:
    try:
        fields = validation.validate_read(req)
    except ValueError as e:
        return {"error": str(e)}

    actor      = fields["actor"]
    asset      = fields["asset"]
    request_id = fields["request_id"]

    with store.transaction() as state:
        # Key-version check: reject if caller supplies an invalid/revoked/future version.
        kv_err = _check_key_version(state, req)
        if kv_err:
            auditlog.record_decision(
                state, request_id, actor, asset, "deny", "key_version_revoked"
            )
            auditlog.record_security_event(
                state, "key_version_rejected", actor, f"version={req.get('key_version')}"
            )
            store.bump_seq(state)
            return kv_err

        # Check policy first
        policy_decision, policy_rule = policy.evaluate_read(state, actor, asset)
        if policy_decision != "allow":
            auditlog.record_decision(state, request_id, actor, asset, "deny", policy_rule)
            auditlog.check_and_record_denial_burst(state, actor)
            store.bump_seq(state)
            return {"decision": "deny"}

        # Check if resource content exists
        body = policy.get_body(state, asset)
        if body is None:
            # Consistent telemetry: never record allow when response is deny!
            auditlog.record_decision(state, request_id, actor, asset, "deny", "asset_missing")
            auditlog.check_and_record_denial_burst(state, actor)
            store.bump_seq(state)
            return {"decision": "deny"}

        # Both policy and asset check passed: record allow exactly once
        auditlog.record_decision(state, request_id, actor, asset, "allow", policy_rule)
        store.bump_seq(state)
        return {"decision": "allow", "body": body}


def _handle_revoke(req: dict) -> dict:
    try:
        fields = validation.validate_revoke(req)
    except ValueError as e:
        return {"error": str(e)}

    actor = fields["actor"]
    with store.transaction() as state:
        disabled = state.setdefault("disabled", [])
        is_new = actor not in disabled
        if is_new:
            disabled.append(actor)
        auditlog.record_decision(
            state,
            request_id=f"revoke-{actor[:32]}",
            actor=actor,
            asset="*",
            decision="allow",
            rule="actor_revoked" if is_new else "actor_already_revoked",
        )
        # Propagate revocation to multi-node replication journal (Goal 2)
        try:
            prop_res = nodes.propagate_revocation(actor, state, n_nodes=3)
            if "errors" in prop_res:
                auditlog.record_security_event(
                    state, "replication_partial_failure", actor, f"errors={list(prop_res['errors'].keys())}"
                )
        except Exception as e:
            _stderr(f"replication propagation error: {type(e).__name__}: {e}")
            auditlog.record_security_event(state, "replication_propagation_error", actor, str(e)[:64])
        store.bump_seq(state)
    return {}


def _handle_audit(req: dict) -> dict:
    try:
        fields = validation.validate_audit(req)
    except ValueError as e:
        return {"error": str(e)}

    request_id = fields["request_id"]
    state = store.get_state_or_empty()
    entry = auditlog.lookup_decision(state, request_id)
    if entry is None:
        return {"error": "request_id_not_found"}

    return {
        "request_id": entry.get("request_id", request_id),
        "decision":   entry.get("decision", "deny"),
        "rule":       entry.get("rule", ""),
    }


def _handle_rotate(req: dict) -> dict:
    with store.transaction() as state:
        old_version = keyring.current_version(state)
        keyring.rotate(state)
        new_version = keyring.current_version(state)
        auditlog.record_decision(
            state,
            request_id=f"rotate-v{new_version}",
            actor="system",
            asset="*",
            decision="allow",
            rule=f"key_rotated_v{old_version}_to_v{new_version}",
        )
        store.bump_seq(state)

    return {
        "rotated": True,
        "old_version": old_version,
        "new_version": new_version,
        "cutoff": keyring.cutoff_version(state),
        "grace_period": "none",
    }


def _handle_protected_read(req: dict) -> dict:
    """ML-KEM-768 encapsulation + HMAC-SHA-256 proof with consistent key-version enforcement."""
    try:
        fields = validation.validate_protected_read(req)
    except ValueError as e:
        with store.transaction() as state:
            actor = req.get("actor") if isinstance(req.get("actor"), str) else "unknown"
            auditlog.record_security_event(state, "bad_protected_read_request", actor, str(e))
            store.bump_seq(state)
        return {"error": str(e)}

    actor      = fields["actor"]
    asset      = fields["asset"]
    challenge  = fields["challenge"]
    public_key = fields["public_key"]
    req_id     = f"protected-read-{actor[:16]}-{secrets.token_hex(4)}"

    with store.transaction() as state:
        # Consistency: Apply key_version check to protected_read as well!
        kv_err = _check_key_version(state, req)
        if kv_err:
            auditlog.record_decision(state, req_id, actor, asset, "deny", "key_version_revoked")
            auditlog.record_security_event(state, "bad_protected_read_key", actor, "key_revoked")
            store.bump_seq(state)
            return kv_err

        decision, rule = policy.evaluate_read(state, actor, asset)
        if decision != "allow":
            auditlog.record_decision(state, req_id, actor, asset, "deny", rule)
            auditlog.check_and_record_denial_burst(state, actor)
            store.bump_seq(state)
            return {"decision": "deny"}

        body = policy.get_body(state, asset)
        if body is None:
            auditlog.record_decision(state, req_id, actor, asset, "deny", "asset_missing")
            auditlog.check_and_record_denial_burst(state, actor)
            store.bump_seq(state)
            return {"decision": "deny"}

        try:
            result = protected.encapsulate_and_prove(public_key, challenge, body)
            auditlog.record_decision(state, req_id, actor, asset, "allow", rule)
            store.bump_seq(state)
        except ValueError as e:
            auditlog.record_decision(state, req_id, actor, asset, "deny", "invalid_public_key")
            auditlog.record_security_event(state, "bad_protected_read_key", actor, str(e))
            store.bump_seq(state)
            return {"error": str(e)}
        except Exception:
            _stderr("protected_read: encapsulation failed unexpectedly")
            auditlog.record_decision(state, req_id, actor, asset, "deny", "encapsulation_failed")
            store.bump_seq(state)
            return {"error": "internal_error"}

    return result


_HANDLERS = {
    "setup":          _handle_setup,
    "read":           _handle_read,
    "revoke":         _handle_revoke,
    "audit":          _handle_audit,
    "protected_read": _handle_protected_read,
    "rotate":         _handle_rotate,
}


def dispatch(request: dict) -> dict:
    """Main entry point. Called by track4_service.py once per process."""
    try:
        op = request.get("op")
        if not isinstance(op, str) or not op:
            with store.transaction() as state:
                if state.get("audit_key"):
                    auditlog.record_security_event(state, "malformed_request", "unknown", "missing_or_invalid_op")
                    store.bump_seq(state)
            return {"error": "unsupported_operation"}

        handler = _HANDLERS.get(op)
        if handler is None:
            with store.transaction() as state:
                if state.get("audit_key"):
                    auditlog.record_security_event(state, "unknown_op", "unknown", f"op={str(op)[:32]}")
                    store.bump_seq(state)
            return {"error": "unsupported_operation"}

        return handler(request)

    except Exception as exc:
        _stderr(f"unhandled exception in op={request.get('op','?')!r}: {type(exc).__name__}")
        return {"error": "internal_error"}
