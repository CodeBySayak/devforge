"""tests/test_hkdf_vectors.py — RFC 5869 Official Test Vector Verification.

Verifies the HKDF implementation in track4/msg/session.py against published
RFC 5869 Test Case 1 (SHA-256).
"""

import binascii
import unittest
from track4.msg.session import _hkdf_32


class TestRFC5869Vectors(unittest.TestCase):
    def test_rfc5869_test_case_1(self):
        """Test Case 1 from RFC 5869 Section A.1 (HMAC-SHA-256)."""
        ikm = binascii.unhexlify("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        salt = binascii.unhexlify("000102030405060708090a0b0c")
        info = binascii.unhexlify("f0f1f2f3f4f5f6f7f8f9")
        
        # RFC 5869 Test Case 1 gives 42 bytes of OKM.
        # The first 32 bytes are:
        # 3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf
        expected_okm_32 = binascii.unhexlify(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        )
        
        computed_okm = _hkdf_32(ikm=ikm, salt=salt, info=info)
        self.assertEqual(computed_okm, expected_okm_32)


if __name__ == "__main__":
    unittest.main()
