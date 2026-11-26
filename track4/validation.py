"""Input validation for all adapter operations.

Why: reject malformed or oversized input before touching state or crypto.
Every public function raises ValueError with a plain message on bad input.
No secrets are accepted here; they come from the request dict already validated.
"""

# Hard limits — keep the service fast and prevent resource exhaustion.
_MAX_ID_LEN = 256          # actor, asset, request_id: opaque strings
_MAX_BODY_LEN = 1024 * 1024  # 1 MiB for a stored content body
_MAX_KEY_MATERIAL_LEN = 1024
_MAX_CHALLENGE_LEN = 4096
_MAX_REQUEST_SIZE_APPROX = 2 * 1024 * 1024  # 2 MiB guard (best-effort)
_MAX_OWNERS = 1000         # sanity cap on asset count per setup
_MAX_DISABLED = 1000


def _require_str(value, name: str, max_len: int) -> str:
    """Return value if it is a non-empty string with no null bytes and within max_len."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string, got {type(value).__name__}")
    if not value:
        raise ValueError(f"{name} must not be empty")
    if "\x00" in value:
        raise ValueError(f"{name} must not contain null bytes")
    if len(value) > max_len:
        raise ValueError(f"{name} exceeds maximum length {max_len}")
    return value


def _require_str_or_none(value, name: str, max_len: int):
    if value is None:
        return None
    return _require_str(value, name, max_len)


def validate_setup(request: dict) -> dict:
    """Validate a setup request; return cleaned fields."""
    owners_raw = request.get("owners")
    if not isinstance(owners_raw, dict):
        raise ValueError("owners must be an object")
    if len(owners_raw) > _MAX_OWNERS:
        raise ValueError(f"owners exceeds maximum count {_MAX_OWNERS}")

    contents_raw = request.get("contents")
    if not isinstance(contents_raw, dict):
        raise ValueError("contents must be an object")

    disabled_raw = request.get("disabled", [])
    if not isinstance(disabled_raw, list):
        raise ValueError("disabled must be an array")
    if len(disabled_raw) > _MAX_DISABLED:
        raise ValueError(f"disabled exceeds maximum count {_MAX_DISABLED}")

    key_material_raw = request.get("key_material")
    if key_material_raw is not None:
        _require_str(key_material_raw, "key_material", _MAX_KEY_MATERIAL_LEN)

    # Validate every key/value inside owners and contents.
    owners: dict[str, str] = {}
    for k, v in owners_raw.items():
        k2 = _require_str(k, "owners key", _MAX_ID_LEN)
        v2 = _require_str(v, f"owners[{k!r}]", _MAX_ID_LEN)
        owners[k2] = v2

    contents: dict[str, str] = {}
    for k, v in contents_raw.items():
        k2 = _require_str(k, "contents key", _MAX_ID_LEN)
        if not isinstance(v, str):
            raise ValueError(f"contents[{k!r}] must be a string")
        if len(v) > _MAX_BODY_LEN:
            raise ValueError(f"contents[{k!r}] exceeds 1 MiB body limit")
        if "\x00" in v:
            raise ValueError(f"contents[{k!r}] must not contain null bytes")
        contents[k2] = v

    disabled: list[str] = []
    for idx, actor in enumerate(disabled_raw):
        disabled.append(_require_str(actor, f"disabled[{idx}]", _MAX_ID_LEN))

    return {
        "owners": owners,
        "contents": contents,
        "disabled": disabled,
        "key_material": key_material_raw,  # may be None; caller must handle
    }


def validate_read(request: dict) -> dict:
    """Validate a read request; return cleaned fields."""
    return {
        "actor": _require_str(request.get("actor"), "actor", _MAX_ID_LEN),
        "asset": _require_str(request.get("asset"), "asset", _MAX_ID_LEN),
        "request_id": _require_str(request.get("request_id"), "request_id", _MAX_ID_LEN),
    }


def validate_revoke(request: dict) -> dict:
    """Validate a revoke request; return cleaned fields."""
    return {
        "actor": _require_str(request.get("actor"), "actor", _MAX_ID_LEN),
    }


def validate_audit(request: dict) -> dict:
    """Validate an audit request; return cleaned fields."""
    return {
        "request_id": _require_str(request.get("request_id"), "request_id", _MAX_ID_LEN),
    }


def validate_protected_read(request: dict) -> dict:
    """Validate a protected_read request; return cleaned fields."""
    return {
        "actor":      _require_str(request.get("actor"),      "actor",      _MAX_ID_LEN),
        "asset":      _require_str(request.get("asset"),      "asset",      _MAX_ID_LEN),
        "challenge":  _require_str(request.get("challenge"),  "challenge",  _MAX_CHALLENGE_LEN),
        "public_key": _require_str(request.get("public_key"), "public_key", 4096),
    }
