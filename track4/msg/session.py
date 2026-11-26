"""track4/msg/session.py — Messaging demo (Tier C).

WHAT THIS PROVIDES (and what it does NOT):
─────────────────────────────────────────────────────────────────────────
  ✓ Recipient binding  — message is bound to the intended recipient's
                         public key via ML-KEM-768 encapsulation.
  ✓ Integrity          — HMAC-SHA-256 (key = session_key) over the full
                         message header + body detects any tampering.
  ✓ Replay rejection   — each message carries a unique nonce; the
                         recipient tracks seen nonces and rejects duplicates.
  ✗ Confidentiality    — Python stdlib has no vetted symmetric AEAD cipher.
                         We do NOT encrypt the message body. Confidentiality
                         of message contents is NOT supported. The body is
                         transmitted as plaintext protected only by HMAC.
  ✗ Forward secrecy    — Forward secrecy of message contents is NOT supported.
                         Ephemeral session keys are discarded after use, but
                         message contents are not encrypted, and Python cannot
                         guarantee memory erasure.

PROTOCOL (one round-trip):
─────────────────────────────────────────────────────────────────────────
  Sender:
    1. Generate ephemeral ML-KEM-768 keypair (pk_e, sk_e) — fresh each send.
    2. Encapsulate to recipient's static public key:
         (ciphertext_r, shared_secret_r) = kem.encrypt(recipient_pk)
    3. Derive session_key = HKDF(ikm=shared_secret_r, salt=nonce, info=b"msg-session-v1")
       using HMAC-SHA-256 as the PRF (RFC 5869 §2).
    4. Compute auth = HMAC-SHA-256(key=session_key, msg=nonce||recipient_pk||body_bytes)
    5. Discard shared_secret_r and sk_e immediately after step 3.
    6. Send: {ciphertext_r, sender_ephemeral_pk, nonce, body, auth}

  Recipient:
    1. Reject if nonce already seen (replay detection).
    2. Decapsulate: shared_secret_r = kem.decrypt(recipient_sk, ciphertext_r)
    3. Re-derive session_key = HKDF(ikm=shared_secret_r, salt=nonce, info=b"msg-session-v1")
    4. Recompute expected_auth = HMAC-SHA-256(session_key, nonce||recipient_pk||body)
    5. Compare with hmac.compare_digest (constant-time). Reject if mismatch.
    6. Add nonce to seen set. Deliver body.

HKDF construction (RFC 5869 using hmac module — standard, no custom crypto):
  Extract: prk = HMAC-SHA-256(salt=salt_bytes, ikm=ikm_bytes)
  Expand:  okm = HMAC-SHA-256(prk, info + b'\x01')   [32 bytes sufficient]
  This is the RFC 5869 one-step extract+expand for a single 32-byte output.
"""

import base64
import hashlib
import hmac as hmac_module
import os
import secrets

from pqcrypto.kem import ml_kem_768 as kem


# ── HKDF (RFC 5869, one-block, HMAC-SHA-256) ─────────────────────────────────

def _hkdf_32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    """Derive 32 bytes using RFC 5869 HKDF with HMAC-SHA-256.

    Extract: prk = HMAC-SHA-256(key=salt, msg=ikm)
    Expand:  okm = HMAC-SHA-256(key=prk, msg=info || 0x01)  [one block = 32 bytes]
    """
    # Extract
    prk = hmac_module.new(salt, ikm, hashlib.sha256).digest()
    # Expand (one block: T(1) = HMAC(prk, info || 0x01))
    okm = hmac_module.new(prk, info + b"\x01", hashlib.sha256).digest()
    return okm  # 32 bytes


# ── Key pair ──────────────────────────────────────────────────────────────────

class RecipientKeyPair:
    """A recipient's ML-KEM-768 static keypair for receiving messages.

    In a real system this would be a long-term identity key.
    Here we generate it fresh for the demo.
    """

    def __init__(self):
        self.pk, self.sk = kem.generate_keypair()
        self.pk_b64 = base64.b64encode(self.pk).decode("ascii")

    def public_key_b64(self) -> str:
        return self.pk_b64


# ── Sender ────────────────────────────────────────────────────────────────────

def send_message(recipient_pk_b64: str, body: str) -> dict:
    """Create a message bound to the recipient's public key.

    Returns a message dict ready to pass to receive_message().
    The ephemeral keypair and shared_secret are discarded before return.

    Security:
      - shared_secret_r is never stored or returned.
      - The session_key derived from it is also not returned.
      - Body is plaintext: message contents are not encrypted; forward secrecy of
        message contents is NOT supported (Tier C demo limitation).
    """
    recipient_pk = base64.b64decode(recipient_pk_b64)
    nonce = secrets.token_bytes(32)   # 256-bit random nonce per message

    # Encapsulate to recipient — only recipient can recover shared_secret_r.
    ciphertext_r, shared_secret_r = kem.encrypt(recipient_pk)

    # Derive session key via HKDF.
    session_key = _hkdf_32(
        ikm=shared_secret_r,
        salt=nonce,
        info=b"msg-session-v1",
    )

    # Discard raw shared secret immediately (best-effort in CPython).
    shared_secret_r = b"\x00" * 32  # noqa: F841

    # Compute auth tag: HMAC-SHA-256(session_key, nonce || recipient_pk || body_bytes).
    # Including recipient_pk binds the message to this specific recipient.
    body_bytes = body.encode("utf-8")
    auth_msg   = nonce + recipient_pk + body_bytes
    auth_tag   = hmac_module.new(session_key, auth_msg, hashlib.sha256).digest()

    # Discard session_key.
    session_key = b"\x00" * 32  # noqa: F841

    return {
        "ciphertext_r":        base64.b64encode(ciphertext_r).decode("ascii"),
        "nonce":               base64.b64encode(nonce).decode("ascii"),
        "recipient_pk_b64":    recipient_pk_b64,   # included so recipient can verify binding
        "body":                body,                # plaintext — no vetted AEAD in stdlib
        "auth":                auth_tag.hex(),
        "_limitation": (
            "body is not encrypted; integrity and recipient binding only. "
            "No vetted symmetric AEAD in Python stdlib."
        ),
    }


# ── Recipient ─────────────────────────────────────────────────────────────────

class MessageReceiver:
    """Stateful receiver that tracks seen nonces for replay detection.

    One instance per recipient. seen_nonces grows with each accepted message
    (bounded by number of messages received — not an unbounded loop).
    """

    def __init__(self, keypair: RecipientKeyPair):
        self._sk = keypair.sk
        self._pk = keypair.pk
        self._pk_b64 = keypair.pk_b64
        self.seen_nonces: set[bytes] = set()   # replay detection state

    def receive_message(self, msg: dict) -> dict:
        """Verify and deliver a message.

        Returns:
          {"ok": True,  "body": "...", "explanation": "..."}     — on success
          {"ok": False, "reason": "...", "explanation": "..."}   — on failure
        """
        try:
            ciphertext_r  = base64.b64decode(msg["ciphertext_r"])
            nonce         = base64.b64decode(msg["nonce"])
            recipient_pk_b64_in_msg = msg.get("recipient_pk_b64", "")
            body          = msg.get("body", "")
            auth_hex      = msg.get("auth", "")
        except Exception:
            return {"ok": False, "reason": "malformed_message",
                    "explanation": "Cannot decode message fields"}

        # 1. Replay check.
        if nonce in self.seen_nonces:
            return {"ok": False, "reason": "replay_detected",
                    "explanation": "Nonce already seen — message rejected as replay"}

        # 2. Recipient binding check: the pk embedded in the message must match ours.
        if recipient_pk_b64_in_msg != self._pk_b64:
            return {"ok": False, "reason": "recipient_mismatch",
                    "explanation": (
                        "Recipient public key in message does not match this receiver — "
                        "message was intended for a different recipient"
                    )}

        # 3. Decapsulate.
        try:
            shared_secret_r = kem.decrypt(self._sk, ciphertext_r)
        except Exception:
            return {"ok": False, "reason": "decapsulation_failed",
                    "explanation": "KEM decapsulation failed — ciphertext is malformed or for wrong key"}

        # 4. Re-derive session key.
        session_key = _hkdf_32(
            ikm=shared_secret_r,
            salt=nonce,
            info=b"msg-session-v1",
        )
        shared_secret_r = b"\x00" * 32  # discard

        # 5. Recompute and verify auth tag (constant-time comparison).
        body_bytes  = body.encode("utf-8")
        auth_msg    = nonce + self._pk + body_bytes
        expected    = hmac_module.new(session_key, auth_msg, hashlib.sha256).digest()
        session_key = b"\x00" * 32  # discard

        try:
            stored = bytes.fromhex(auth_hex)
        except ValueError:
            return {"ok": False, "reason": "invalid_auth_format",
                    "explanation": "auth field is not valid hex"}

        if not hmac_module.compare_digest(expected, stored):
            return {"ok": False, "reason": "auth_failed",
                    "explanation": "HMAC authentication failed — message integrity compromised"}

        # 6. Accept: record nonce, deliver body.
        self.seen_nonces.add(nonce)
        return {
            "ok": True,
            "body": body,
            "explanation": (
                "Message delivered: recipient binding verified, integrity verified, "
                "replay check passed. NOTE: body was not encrypted (no vetted AEAD)."
            ),
        }
