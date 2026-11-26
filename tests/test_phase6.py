"""Phase 6 tests: messaging demo — recipient binding, replay, forward secrecy, integrity.

Run with:  python -m unittest tests/test_phase6.py
All test data is synthetic. No hard-coded secrets.
"""

import hashlib
import hmac as hmac_module
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from track4.msg.session import (
    MessageReceiver,
    RecipientKeyPair,
    _hkdf_32,
    send_message,
)


class TestHKDF(unittest.TestCase):
    """Verify HKDF construction matches RFC 5869 structure."""

    def test_output_is_32_bytes(self):
        import secrets
        okm = _hkdf_32(
            ikm=secrets.token_bytes(32),
            salt=secrets.token_bytes(32),
            info=b"test",
        )
        self.assertEqual(len(okm), 32)

    def test_deterministic_given_same_inputs(self):
        import secrets
        ikm  = secrets.token_bytes(32)
        salt = secrets.token_bytes(32)
        k1 = _hkdf_32(ikm, salt, b"info")
        k2 = _hkdf_32(ikm, salt, b"info")
        self.assertEqual(k1, k2)

    def test_different_salt_gives_different_key(self):
        import secrets
        ikm = secrets.token_bytes(32)
        k1 = _hkdf_32(ikm, b"salt1", b"info")
        k2 = _hkdf_32(ikm, b"salt2", b"info")
        self.assertNotEqual(k1, k2)

    def test_different_info_gives_different_key(self):
        import secrets
        ikm  = secrets.token_bytes(32)
        salt = secrets.token_bytes(32)
        k1 = _hkdf_32(ikm, salt, b"ctx-a")
        k2 = _hkdf_32(ikm, salt, b"ctx-b")
        self.assertNotEqual(k1, k2)


class TestMessagingRoundTrip(unittest.TestCase):

    def setUp(self):
        self._kp = RecipientKeyPair()
        self._rx = MessageReceiver(self._kp)

    def test_basic_round_trip(self):
        """Sender sends, recipient receives and verifies."""
        msg = send_message(self._kp.public_key_b64(), "hello world")
        result = self._rx.receive_message(msg)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["body"], "hello world")

    def test_body_in_response_matches_sent(self):
        body = "sensitive document content"
        msg = send_message(self._kp.public_key_b64(), body)
        result = self._rx.receive_message(msg)
        self.assertEqual(result["body"], body)

    def test_multiple_messages_all_accepted(self):
        for i in range(5):
            msg = send_message(self._kp.public_key_b64(), f"message {i}")
            result = self._rx.receive_message(msg)
            self.assertTrue(result["ok"], f"Message {i} failed: {result}")


class TestReplayDetection(unittest.TestCase):

    def setUp(self):
        self._kp = RecipientKeyPair()
        self._rx = MessageReceiver(self._kp)

    def test_duplicate_message_rejected(self):
        """The exact same message dict sent twice must be rejected on the second send."""
        msg = send_message(self._kp.public_key_b64(), "replay test")
        r1 = self._rx.receive_message(msg)
        self.assertTrue(r1["ok"])
        r2 = self._rx.receive_message(msg)
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["reason"], "replay_detected")

    def test_different_messages_both_accepted(self):
        """Two distinct messages (different nonces) are both accepted."""
        m1 = send_message(self._kp.public_key_b64(), "msg-1")
        m2 = send_message(self._kp.public_key_b64(), "msg-2")
        self.assertTrue(self._rx.receive_message(m1)["ok"])
        self.assertTrue(self._rx.receive_message(m2)["ok"])

    def test_seen_nonce_set_grows(self):
        for i in range(3):
            msg = send_message(self._kp.public_key_b64(), f"m{i}")
            self._rx.receive_message(msg)
        self.assertEqual(len(self._rx.seen_nonces), 3)


class TestRecipientBinding(unittest.TestCase):

    def setUp(self):
        self._kp1 = RecipientKeyPair()
        self._kp2 = RecipientKeyPair()
        self._rx1 = MessageReceiver(self._kp1)
        self._rx2 = MessageReceiver(self._kp2)

    def test_message_for_kp1_rejected_by_kp2_receiver(self):
        """A message intended for kp1 must be rejected by a receiver holding kp2."""
        msg = send_message(self._kp1.public_key_b64(), "secret")
        result = self._rx2.receive_message(msg)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "recipient_mismatch",
                         f"Expected recipient_mismatch, got: {result}")

    def test_message_accepted_by_correct_recipient(self):
        msg = send_message(self._kp2.public_key_b64(), "for kp2")
        result = self._rx2.receive_message(msg)
        self.assertTrue(result["ok"])

    def test_body_not_delivered_to_wrong_recipient(self):
        """Wrong recipient must not receive the body."""
        msg = send_message(self._kp1.public_key_b64(), "confidential")
        result = self._rx2.receive_message(msg)
        self.assertFalse(result["ok"])
        self.assertNotIn("body", result)


class TestIntegrityProtection(unittest.TestCase):

    def setUp(self):
        self._kp = RecipientKeyPair()
        self._rx = MessageReceiver(self._kp)

    def test_tampered_body_rejected(self):
        """If the body is changed after sending, auth check must fail."""
        msg = send_message(self._kp.public_key_b64(), "original body")
        tampered = dict(msg)
        tampered["body"] = "tampered body"
        result = self._rx.receive_message(tampered)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "auth_failed")

    def test_tampered_auth_rejected(self):
        """If the auth tag is modified, verification must fail."""
        msg = send_message(self._kp.public_key_b64(), "body")
        tampered = dict(msg)
        # Flip the last hex character.
        old = tampered["auth"]
        tampered["auth"] = old[:-1] + ("0" if old[-1] != "0" else "1")
        result = self._rx.receive_message(tampered)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "auth_failed")

    def test_malformed_message_handled_cleanly(self):
        result = self._rx.receive_message({"ciphertext_r": "not-base64!!!", "nonce": ""})
        self.assertFalse(result["ok"])
        self.assertIn("reason", result)
        self.assertIn("explanation", result)


class TestForwardSecrecy(unittest.TestCase):
    """
    Forward secrecy test: demonstrates that session keys are ephemeral.
    We cannot directly prove CPython erases memory, but we can show that
    each send produces a unique ciphertext (different ephemeral KEM output)
    and that the auth tag for the same body differs on each send.
    If keys were reused, the same body would produce the same auth. It doesn't.
    """

    def setUp(self):
        self._kp = RecipientKeyPair()

    def test_same_body_produces_different_ciphertext_each_send(self):
        """Each send generates a fresh ephemeral KEM ciphertext — keys are not reused."""
        m1 = send_message(self._kp.public_key_b64(), "same body")
        m2 = send_message(self._kp.public_key_b64(), "same body")
        self.assertNotEqual(m1["ciphertext_r"], m2["ciphertext_r"],
                            "Each send must use a fresh ephemeral KEM encapsulation")

    def test_same_body_produces_different_auth_each_send(self):
        """Different nonces → different session keys → different HMAC tags."""
        m1 = send_message(self._kp.public_key_b64(), "same body")
        m2 = send_message(self._kp.public_key_b64(), "same body")
        self.assertNotEqual(m1["auth"], m2["auth"],
                            "Different nonces must produce different auth tags")
        # But both should verify correctly with their respective receivers.
        rx1 = MessageReceiver(self._kp)
        self.assertTrue(rx1.receive_message(m1)["ok"])
        self.assertTrue(rx1.receive_message(m2)["ok"])

    def test_limitation_body_not_encrypted(self):
        """The limitation must be honestly stated in every message."""
        msg = send_message(self._kp.public_key_b64(), "plaintext")
        self.assertIn("_limitation", msg)
        self.assertIn("not encrypted", msg["_limitation"])


if __name__ == "__main__":
    unittest.main()
