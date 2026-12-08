import importlib.util
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("md5_prefix_collision", LAB / "task2_3a/md5-prefix-collision.py")
MD5 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MD5)


class PrefixCollisionTests(unittest.TestCase):
    def fixture(self, size=63):
        root = LAB / "fixtures/md5"
        return ((root / f"prefix-{size}.bin").read_bytes(),
                (root / str(size) / "out1.bin").read_bytes(),
                (root / str(size) / "out2.bin").read_bytes())

    def test_block_boundaries(self):
        for size, expected in ((0, 0), (1, 64), (63, 64), (64, 64), (65, 128), (128, 128)):
            with self.subTest(size=size):
                self.assertEqual(MD5.padded_prefix_length(size), expected)
        with self.assertRaises(ValueError):
            MD5.padded_prefix_length(-1)

    def test_real_generated_pairs(self):
        for size in (63, 64):
            with self.subTest(size=size):
                prefix, left, right = self.fixture(size)
                self.assertEqual(prefix, b"A" * size)
                result = MD5.verify_collision(prefix, left, right)
                self.assertTrue(result["valid"])
                self.assertEqual(result["observed_output_sizes"], [192, 192])
                self.assertEqual(result["observed_fill_left_hex"], "00" if size == 63 else "")
                self.assertNotEqual(result["sha256"][0], result["sha256"][1])

    def test_identical_pair_rejected(self):
        prefix, left, _ = self.fixture()
        self.assertFalse(MD5.verify_collision(prefix, left, left)["valid"])

    def test_wrong_prefix_rejected(self):
        _, left, right = self.fixture()
        self.assertFalse(MD5.verify_collision(b"B" * 63, left, right)["valid"])

    def test_altered_zero_fill_rejected(self):
        prefix, left, right = self.fixture()
        changed = left[:63] + b"\x01" + left[64:]
        result = MD5.verify_collision(prefix, changed, right)
        self.assertFalse(result["checks"]["left_prefix_and_zero_fill"])
        self.assertFalse(result["valid"])

    def test_truncated_output_rejected(self):
        prefix, left, right = self.fixture()
        result = MD5.verify_collision(prefix, left[:-1], right)
        self.assertFalse(result["checks"]["expected_output_lengths"])
        self.assertFalse(result["valid"])

    def test_changed_collision_block_rejected(self):
        prefix, left, right = self.fixture()
        self.assertFalse(MD5.verify_collision(prefix, left, right[:-1] + bytes([right[-1] ^ 1]))["valid"])

    def test_prefix_creation_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(MD5.main(["make-prefixes", "--out-dir", temporary]), 0)
            original = (Path(temporary) / "prefix-63.bin").read_bytes()
            self.assertEqual(MD5.main(["make-prefixes", "--out-dir", temporary]), 1)
            self.assertEqual((Path(temporary) / "prefix-63.bin").read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
