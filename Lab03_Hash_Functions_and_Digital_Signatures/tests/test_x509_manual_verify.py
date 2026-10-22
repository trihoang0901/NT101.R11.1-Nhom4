import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import SignatureAlgorithmOID

LAB = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("x509_manual_verify", LAB / "task2_3b/x509-manual-verify.py")
X509 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(X509)


class ManualSignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.leaf = X509.load_certificate(LAB / "fixtures/x509/leaf.pem")
        cls.issuer = X509.load_certificate(LAB / "fixtures/x509/issuer.pem")
        cls.key = cls.issuer.public_key().public_numbers()

    def verify(self, tbs=None, signature=None, n=None, e=None):
        return X509.verify_rsa_signature(
            self.leaf.tbs_certificate_bytes if tbs is None else tbs,
            self.leaf.signature if signature is None else signature,
            self.key.n if n is None else n, self.key.e if e is None else e)

    def test_real_certificate(self):
        result = X509.verify_certificate(self.leaf, self.issuer)
        self.assertTrue(result["valid"])
        self.assertEqual(result["recovered_em_hex"], result["expected_em_hex"])

    def test_saved_openssl_agrees(self):
        evidence = LAB / "evidence/task-2-3b"
        self.assertIn("Verified OK", (evidence / "openssl-dgst.txt").read_text())
        saved = json.loads((evidence / "manual-verification.json").read_text(encoding="utf-8"))
        self.assertEqual(self.verify()["tbs_sha256"], saved["tbs_sha256"])
        self.assertEqual(saved["leaf_der_sha256"], X509.verify_certificate(self.leaf, self.issuer)["leaf_der_sha256"])

    def test_tbs_full_tlv_matches_openssl_boundaries(self):
        boundary = json.loads((LAB / "evidence/task-2-3b/tbs-boundaries.json").read_text())
        raw = self.leaf.public_bytes(serialization.Encoding.DER)
        start = boundary["offset"]
        self.assertEqual(raw[start:start + boundary["total_tlv_length"]], self.leaf.tbs_certificate_bytes)
        self.assertEqual(self.leaf.tbs_certificate_bytes[0], 0x30)

    def test_tampered_tbs(self):
        tbs = self.leaf.tbs_certificate_bytes
        self.assertFalse(self.verify(tbs=tbs[:-1] + bytes([tbs[-1] ^ 1]))["valid"])

    def test_tampered_signature(self):
        signature = self.leaf.signature
        self.assertFalse(self.verify(signature=signature[:-1] + bytes([signature[-1] ^ 1]))["valid"])

    def test_wrong_issuer_key(self):
        wrong = self.leaf.public_key().public_numbers()
        self.assertNotEqual(wrong.n, self.key.n)
        self.assertFalse(self.verify(n=wrong.n, e=wrong.e)["valid"])

    def test_signature_lengths(self):
        for signature in (self.leaf.signature[:-1], b"\x00" + self.leaf.signature):
            with self.subTest(size=len(signature)), self.assertRaises(ValueError):
                self.verify(signature=signature)

    def test_signature_out_of_range(self):
        with self.assertRaises(ValueError):
            self.verify(signature=self.key.n.to_bytes(len(self.leaf.signature), "big"))

    def test_invalid_rsa_domain(self):
        for n, e in ((0, 3), (10, 3), (11, 2), (11, 11), (11, 1)):
            with self.subTest(n=n, e=e), self.assertRaises(ValueError):
                self.verify(n=n, e=e)

    def test_entire_encoded_message_checked(self):
        tbs = self.leaf.tbs_certificate_bytes
        expected = X509.expected_encoded_message(tbs, 256)
        self.assertTrue(X509.verify_encoded_message(expected, tbs, 256))
        for offset in (0, 1, 2, 100, 203, 204, 210, 223, 255):
            with self.subTest(offset=offset):
                changed = bytearray(expected)
                changed[offset] ^= 1
                self.assertFalse(X509.verify_encoded_message(changed, tbs, 256))
        self.assertFalse(X509.verify_encoded_message(expected[1:], tbs, 256))
        self.assertFalse(X509.verify_encoded_message(expected + b"\x00", tbs, 256))

    def test_minimum_ff_padding(self):
        minimum_size = len(X509.SHA256_DIGEST_INFO) + 32 + 3 + 8
        encoded = X509.expected_encoded_message(b"TBS", minimum_size)
        self.assertEqual(encoded[:11], b"\x00\x01" + b"\xff" * 8 + b"\x00")
        self.assertTrue(X509.verify_encoded_message(encoded, b"TBS", minimum_size))
        with self.assertRaises(ValueError):
            X509.expected_encoded_message(b"TBS", minimum_size - 1)

    def test_unsupported_signature_oid_rejected(self):
        for oid in (SignatureAlgorithmOID.RSASSA_PSS, SignatureAlgorithmOID.ECDSA_WITH_SHA256):
            with self.subTest(oid=oid), self.assertRaises(ValueError):
                X509.check_certificate_pair(SimpleNamespace(signature_algorithm_oid=oid), self.issuer)

    def test_wrong_issuer_dn_rejected(self):
        with self.assertRaises(ValueError):
            X509.check_certificate_pair(self.leaf, self.leaf)

    def test_malformed_certificate_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "invalid.pem"
            path.write_bytes(b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----")
            with self.assertRaises(ValueError):
                X509.load_certificate(path)

    def test_der_loading_and_extract_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as temporary:
            X509.extract_certificate_data(self.leaf, self.issuer, temporary)
            loaded = X509.load_certificate(Path(temporary) / "leaf.der")
            self.assertEqual(loaded.signature, self.leaf.signature)
            with self.assertRaises(ValueError):
                X509.extract_certificate_data(self.leaf, self.issuer, temporary)


if __name__ == "__main__":
    unittest.main()
