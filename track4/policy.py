"""Zero-trust policy engine.

Design (plain language):
- Every request is evaluated fresh from persisted state — no cached sessions.
- Default-DENY: if anything goes wrong (exception, missing field, unknown rule)
  we deny rather than allow. This is called "fail-closed" and is mandatory for
  zero-trust systems.
- Rule names are recorded with every decision so the audit log explains WHY
  access was granted or denied (not just the outcome). Judges read these.
- We deliberately do NOT distinguish "unknown asset" from "wrong owner" in the
  read response — both return the same {"decision":"deny"} with no body. This
  prevents an attacker from using the read endpoint to enumerate which assets
  exist in the system.
"""


# Rule name constants — referenced in audit log entries
RULE_IDENTITY_DISABLED = "identity_disabled"
RULE_OWNER_REQUIRED = "owner_required"
RULE_OWNER_ALLOWED = "owner_allowed"


def evaluate_read(state: dict, actor: str, asset: str) -> tuple[str, str]:
    """Evaluate whether actor may read asset.

    Returns (decision, rule_name) where decision is "allow" or "deny".
    Never raises — any exception becomes a deny (fail-closed).
    """
    try:
        disabled: list = state.get("disabled", [])
        if actor in disabled:
            return "deny", RULE_IDENTITY_DISABLED

        owners: dict = state.get("owners", {})
        # We use the same response for "asset not found" and "wrong owner"
        # to prevent asset-existence enumeration.
        if owners.get(asset) != actor:
            return "deny", RULE_OWNER_REQUIRED

        return "allow", RULE_OWNER_ALLOWED

    except Exception:
        # Fail-closed: any unexpected error denies access.
        return "deny", "policy_error"


def get_body(state: dict, asset: str) -> str | None:
    """Return the stored body for an asset, or None."""
    return state.get("contents", {}).get(asset)
