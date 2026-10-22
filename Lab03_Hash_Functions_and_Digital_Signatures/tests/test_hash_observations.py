import hashlib
import importlib.util
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("hash_observations", LAB / "task2_2/hash-observations.py")
HASH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HASH)


class HashObservationsTests(unittest.TestCase):
    def test_pdf_vectors(self):
        left, right = map(HASH.decode_hex, HASH.MESSAGE_HEX)
        result = HASH.compare_bytes(left, right)
        self.assertEqual((len(left), len(right)), (128, 128))
        self.assertTrue(result["collision"])
        self.assertEqual(result["left"]["md5"], "79054025255fb1a26e4bc422aef54eb4")
        self.assertEqual([item["offset"] for item in result["differences"]], [19, 45, 59, 83, 109, 123])

    def test_hex_is_decoded_before_hashing(self):
        self.assertEqual(HASH.decode_hex(" 41\n42\t43 "), b"ABC")
        self.assertNotEqual(hashlib.md5(b"414243").digest(), hashlib.md5(HASH.decode_hex("414243")).digest())

    def test_reject_malformed_hex(self):
        for text in ("", "  ", "0", "gg", "0x41", "4 1 2"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                HASH.decode_hex(text)

    def test_unequal_lengths(self):
        self.assertEqual(HASH.byte_differences(b"ab", b"a"), [{"offset": 1, "left": 98, "right": None}])

    def test_identical_inputs_are_not_collision(self):
        self.assertFalse(HASH.compare_bytes(b"abc", b"abc")["collision"])

    def test_unsupported_algorithm(self):
        with self.assertRaises(ValueError):
            HASH.compare_bytes(b"a", b"b", "unknown")

    def test_real_linux_samples(self):
        samples = LAB / "fixtures/hash-samples"
        result = HASH.compare_bytes((samples / "hello").read_bytes(), (samples / "erase").read_bytes())
        self.assertTrue(result["collision"])
        self.assertEqual(result["left"]["md5"], "da5c61e1edc0f18337e46418e48c1290")

    def test_real_shattered_pdfs(self):
        samples = LAB / "fixtures/hash-samples"
        data = [(samples / f"shattered-{i}.pdf").read_bytes() for i in (1, 2)]
        self.assertTrue(all(item.startswith(b"%PDF-") for item in data))
        result = HASH.compare_bytes(*data, "sha1")
        self.assertTrue(result["collision"])
        self.assertEqual(result["left"]["sha1"], "38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
        self.assertNotEqual(result["left"]["sha256"], result["right"]["sha256"])


if __name__ == "__main__":
    unittest.main()
