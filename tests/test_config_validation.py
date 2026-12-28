import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "components" / "snmp"))
from config_helpers import validate_bounded_utf8_string, validate_printable_ascii_string


class BoundedUtf8ValidationTests(unittest.TestCase):
    def test_accepts_boundary_length(self):
        self.assertEqual(validate_bounded_utf8_string("x" * 64, 64, non_empty=True), "x" * 64)

    def test_counts_encoded_utf8_bytes(self):
        self.assertEqual(validate_bounded_utf8_string("é" * 32, 64, non_empty=True), "é" * 32)
        with self.assertRaisesRegex(ValueError, "64 UTF-8 bytes"):
            validate_bounded_utf8_string("é" * 33, 64, non_empty=True)

    def test_rejects_empty_community(self):
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            validate_bounded_utf8_string("", 64, non_empty=True)

    def test_rejects_nul(self):
        with self.assertRaisesRegex(ValueError, "NUL"):
            validate_bounded_utf8_string("public\0private", 64)

    def test_rejects_invalid_unicode(self):
        with self.assertRaisesRegex(ValueError, "valid UTF-8"):
            validate_bounded_utf8_string("\ud800", 64)

    def test_allows_empty_optional_metadata(self):
        self.assertEqual(validate_bounded_utf8_string("", 255), "")
        self.assertEqual(validate_printable_ascii_string("", 255), "")

    def test_accepts_printable_ascii_metadata(self):
        self.assertEqual(validate_printable_ascii_string("Network closet", 255), "Network closet")

    def test_rejects_non_ascii_metadata(self):
        with self.assertRaisesRegex(ValueError, "printable ASCII"):
            validate_printable_ascii_string("Café", 255)

    def test_rejects_control_characters_in_metadata(self):
        with self.assertRaisesRegex(ValueError, "printable ASCII"):
            validate_printable_ascii_string("Home\nLab", 255)


if __name__ == "__main__":
    unittest.main()
