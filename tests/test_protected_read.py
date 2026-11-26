"""Client-side round-trip test for protected_read.

The spec says: "Write tests/test_protected_read.py that plays the client side:
make a keypair, call protected_read, decrypt the ciphertext, recompute the HMAC
proof, and compare."

Design (plain language):
- We generate a fresh ML-KEM-768 keypair (the "client").
- We call dispatch with op=protected_read, sending the base64-encoded public key
  and a fresh challenge.
- The server encapsulates to our public key and returns (ciphertext, proof).
- We decrypt the ciphertext with our private key → shared_secret.
- We recompute HMAC-SHA-256(key=shared_secret, msg=challenge+body).
- We compare our HMAC with the server's proof using hmac.compare_digest
  (constant-time comparison to prevent timing attacks).
- Tests also cover the denied case, the revoked case, a bad public key, and that
  the body never appears in any server response field.
"""

import base64
import hashlib
import hmac as hmac_module
import os
import secrets
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pqcrypto.kem import ml_kem_768 as kem

from team_app import dispatch


def call(request: dict, state_dir: str) -> dict:
    old = os.environ.get("TRACK4_STATE_DIR")
    os.environ["TRACK4_STATE_DIR"] = state_dir
    try:
        return dispatch(request)
    finally:
        if old is None:
            os.environ.pop("TRACK4_STATE_DIR", None)
        else:
            os.environ["TRACK4_STATE_DIR"] = old


def _client_verify(
    sk: bytes,
    ciphertext_b64: str,
    proof_hex: str,
    challenge: str,
    body: str,
) -> bool:
    """Client-side: decrypt ciphertext, recompute HMAC, compare (constant-time)."""
    ciphertext_raw = base64.b64decode(ciphertext_b64)
    shared_secret = kem.decrypt(sk, ciphertext_raw)
    msg = challenge.encode("utf-8") + body.encode("utf-8")
    expected = hmac_module.new(shared_secret, msg, hashlib.sha256).digest()
    # constant-time comparison — prevents timing side-channel
    return hmac_module.compare_digest(expected.hex(), proof_hex)


class TestProtectedReadRoundTrip(unittest.TestCase):
    """Full client/server round-trip."""

    def setUp(self):
        self._td = tempfile.mkdtemp()
        self._actor = secrets.token_hex(8)
        self._peer  = secrets.token_hex(8)
        self._asset = secrets.token_hex(8)
        self._other = secrets.token_hex(8)
        self._body  = "secret resource body " + secrets.token_hex(12)
        self._peer_body = "peer body " + secrets.token_hex(12)
        call({"op": "setup",
              "owners": {
                  self._asset: self._actor,
                  self._other: self._peer,
              },
              "contents": {
                  self._asset: self._body,
                  self._other: self._peer_body,
              },
              "disabled": [],
              "key_material": secrets.token_hex(16)}, self._td)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._td, ignore_errors=True)

    def test_round_trip_proof_matches(self):
        """Core spec test: generate keypair → protected_read → decrypt → verify HMAC."""
        pk, sk = kem.generate_keypair()
        pk_b64 = base64.b64encode(pk).decode("ascii")
        challenge = "nonce-" + secrets.token_hex(16)

        resp = call({
            "op": "protected_read",
            "actor": self._actor,
            "asset": self._asset,
            "challenge": challenge,
            "public_key": pk_b64,
        }, self._td)

        self.assertIn("ciphertext", resp, f"Expected ciphertext in response: {resp}")
        self.assertIn("proof",      resp, f"Expected proof in response: {resp}")
        self.assertNotIn("error",   resp)

        ok = _client_verify(sk, resp["ciphertext"], resp["proof"], challenge, self._body)
        self.assertTrue(ok, "Client HMAC verification failed — proof mismatch")

    def test_ciphertext_and_proof_sizes(self):
        """Ciphertext must decode to 1088 bytes; proof must be 64 hex chars."""
        pk, sk = kem.generate_keypair()
        challenge = secrets.token_hex(16)
        resp = call({
            "op": "protected_read",
            "actor": self._actor, "asset": self._asset,
            "challenge": challenge,
            "public_key": base64.b64encode(pk).decode(),
        }, self._td)
        self.assertEqual(len(base64.b64decode(resp["ciphertext"])), 1088)
        self.assertEqual(len(resp["proof"]), 64)
        self.assertEqual(resp["proof"], resp["proof"].lower(),
                         "proof must be lowercase hex")

    def test_different_challenge_gives_different_proof(self):
        """The challenge is a nonce — different challenges must give different proofs."""
        pk, sk = kem.generate_keypair()
        pk_b64 = base64.b64encode(pk).decode()
        resp1 = call({"op": "protected_read", "actor": self._actor,
                      "asset": self._asset, "challenge": "c1", "public_key": pk_b64}, self._td)
        resp2 = call({"op": "protected_read", "actor": self._actor,
                      "asset": self._asset, "challenge": "c2", "public_key": pk_b64}, self._td)
        # Proofs must differ (different challenge → different KEM output → different HMAC).
        # Ciphertexts also differ because KEM is randomised.
        self.assertNotEqual(resp1["proof"], resp2["proof"],
                            "Different challenges should produce different proofs")

    def test_body_not_in_response(self):
        """The raw body must NEVER appear in any server response field."""
        pk, _ = kem.generate_keypair()
        resp = call({
            "op": "protected_read",
            "actor": self._actor, "asset": self._asset,
            "challenge": "ch", "public_key": base64.b64encode(pk).decode(),
        }, self._td)
        import json
        resp_str = json.dumps(resp)
        self.assertNotIn(self._body, resp_str,
                         "Body must not appear in plaintext in response")

    def test_wrong_actor_denied(self):
        """Wrong actor must get {"decision":"deny"} with no ciphertext/proof."""
        pk, _ = kem.generate_keypair()
        resp = call({
            "op": "protected_read",
            "actor": self._peer,       # peer does NOT own self._asset
            "asset": self._asset,
            "challenge": "ch",
            "public_key": base64.b64encode(pk).decode(),
        }, self._td)
        self.assertEqual(resp.get("decision"), "deny")
        self.assertNotIn("ciphertext", resp)
        self.assertNotIn("proof", resp)

    def test_revoked_actor_denied(self):
        """Revoked actor must be denied for protected_read too."""
        call({"op": "revoke", "actor": self._actor}, self._td)
        pk, _ = kem.generate_keypair()
        resp = call({
            "op": "protected_read",
            "actor": self._actor, "asset": self._asset,
            "challenge": "ch",
            "public_key": base64.b64encode(pk).decode(),
        }, self._td)
        self.assertEqual(resp.get("decision"), "deny")
        self.assertNotIn("ciphertext", resp)

    def test_malformed_public_key_returns_clean_error(self):
        """A malformed public key must return a clean error — no body, no stack trace."""
        resp = call({
            "op": "protected_read",
            "actor": self._actor, "asset": self._asset,
            "challenge": "ch",
            "public_key": "not-valid-base64!!!",
        }, self._td)
        self.assertIn("error", resp)
        self.assertNotIn("ciphertext", resp)
        self.assertNotIn(self._body, str(resp))

    def test_wrong_length_public_key_returns_clean_error(self):
        """A correctly-encoded but wrong-sized key must return a clean error."""
        # 100 random bytes encoded as base64 — valid base64, wrong length.
        short_key = base64.b64encode(secrets.token_bytes(100)).decode()
        resp = call({
            "op": "protected_read",
            "actor": self._actor, "asset": self._asset,
            "challenge": "ch",
            "public_key": short_key,
        }, self._td)
        self.assertIn("error", resp)
        self.assertNotIn(self._body, str(resp))

    def test_peer_can_still_read_own_asset_after_actor_protected_read(self):
        """protected_read on one asset must not affect another actor's access."""
        pk, sk = kem.generate_keypair()
        # actor reads their asset via protected_read
        call({"op": "protected_read", "actor": self._actor,
              "asset": self._asset, "challenge": "ch",
              "public_key": base64.b64encode(pk).decode()}, self._td)
        # peer should still read their own asset normally
        resp = call({"op": "read", "actor": self._peer,
                     "asset": self._other, "request_id": "rp"}, self._td)
        self.assertEqual(resp["decision"], "allow")
        self.assertEqual(resp["body"], self._peer_body)

    def test_wrong_private_key_produces_wrong_proof(self):
        """Decrypting with the wrong private key must not produce a matching proof.

        This shows that only the holder of the matching private key can verify.
        It is a probabilistic test — the chance of a collision is 2^-256.
        """
        pk, _sk = kem.generate_keypair()
        _pk2, sk_wrong = kem.generate_keypair()   # completely different keypair
        challenge = secrets.token_hex(16)
        resp = call({
            "op": "protected_read",
            "actor": self._actor, "asset": self._asset,
            "challenge": challenge,
            "public_key": base64.b64encode(pk).decode(),
        }, self._td)
        self.assertIn("ciphertext", resp)
        # Decrypt with WRONG private key → wrong shared_secret → wrong HMAC.
        ok = _client_verify(sk_wrong, resp["ciphertext"], resp["proof"],
                            challenge, self._body)
        self.assertFalse(ok, "Wrong private key should NOT verify the proof")


if __name__ == "__main__":
    unittest.main()
