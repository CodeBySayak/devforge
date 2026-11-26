"""Protected read — ML-KEM-768 encapsulation + HMAC-SHA-256 proof.

Design (plain language):
- The caller sends their ML-KEM-768 public key (standard Base64, 1184 raw bytes)
  and a fresh challenge string.
- We check the access policy exactly like a normal read (same disabled / owner check).
- If authorised:
  1. Call pqcrypto ml_kem_768.encrypt(public_key) → (ciphertext, shared_secret).
     The shared_secret is a 32-byte random value that only the holder of the
     private key can recover. It never leaves this process.
  2. Compute proof = HMAC-SHA-256(key=shared_secret, msg=challenge_bytes + body_bytes).
     'challenge_bytes' are the UTF-8 bytes of the challenge string.
     'body_bytes' are the UTF-8 bytes of the stored resource body.
     There is NO separator between challenge and body — this matches the spec exactly.
  3. Return {"ciphertext": base64(ciphertext), "proof": hex(proof)}.
- shared_secret is used only inside this function; it is not stored anywhere.
- If the public_key is malformed (wrong length, bad base64) we return a clean
  error — no stack trace, no secret material.
- Request-key proof: the KEM ciphertext and HMAC proof demonstrate possession
  of the private key corresponding to the public key supplied in this request.
  The adapter does NOT authenticate that public key as belonging to the supplied
  actor identity. The fresh challenge prevents reuse of an old proof for a new
  challenge. The client decapsulates and recomputes HMAC(shared_secret, challenge+body).

Security note on HMAC key = shared_secret:
  The spec says "key = shared_secret". The shared_secret is 32 bytes of random
  output from ML-KEM, which is a suitable HMAC key — it has 256 bits of entropy
  and is never transmitted in plaintext.
"""

import base64
import hashlib
import hmac as hmac_module

from pqcrypto.kem import ml_kem_768 as kem


# Expected raw byte sizes (verified by test against pqcrypto==0.4.0).
_PK_SIZE = 1184
_CT_SIZE = 1088
_SS_SIZE = 32


def _decode_public_key(public_key_b64: str) -> bytes:
    """Decode a standard-Base64 public key string; raise ValueError on any problem."""
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except Exception:
        raise ValueError("public_key: invalid base64 encoding")
    if len(raw) != _PK_SIZE:
        raise ValueError(
            f"public_key: expected {_PK_SIZE} bytes, got {len(raw)}"
        )
    return raw


def encapsulate_and_prove(
    public_key_b64: str,
    challenge: str,
    body: str,
) -> dict:
    """Perform KEM encapsulation and compute the HMAC proof.

    Returns {"ciphertext": <std-base64>, "proof": <lowercase-hex>}.
    Raises ValueError on a malformed public key.
    shared_secret never leaves this function.
    """
    pk_raw = _decode_public_key(public_key_b64)

    # Encapsulate: generates a fresh random (ciphertext, shared_secret) pair.
    # pqcrypto raises ValueError if pk_raw is the wrong size (already checked above,
    # but the library double-checks).
    ciphertext_raw, shared_secret = kem.encrypt(pk_raw)
    # shared_secret is bytes of length 32.

    # Compute HMAC-SHA-256 proof.
    # Key   = shared_secret (32 bytes of KEM output).
    # Msg   = UTF-8(challenge) || UTF-8(body)  — no separator, per spec.
    msg = challenge.encode("utf-8") + body.encode("utf-8")
    proof_bytes = hmac_module.new(shared_secret, msg, hashlib.sha256).digest()
    proof_hex = proof_bytes.hex()  # lowercase hex, 64 chars

    ciphertext_b64 = base64.b64encode(ciphertext_raw).decode("ascii")

    # Explicitly overwrite shared_secret in memory before returning.
    # Python doesn't guarantee this, but it's best-practice to signal intent.
    shared_secret = b"\x00" * _SS_SIZE  # noqa: F841

    return {
        "ciphertext": ciphertext_b64,
        "proof": proof_hex,
    }
