import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "components" / "snmp"))
from config_helpers import (
    MAX_ALLOWED_CLIENTS,
    validate_bounded_utf8_string,
    validate_ipv4_allowlist,
    validate_printable_ascii_string,
)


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

    def test_empty_allowlist_preserves_allow_all_behavior(self):
        self.assertEqual(validate_ipv4_allowlist([]), [])

    def test_accepts_and_normalizes_ipv4_allowlist(self):
        self.assertEqual(
            validate_ipv4_allowlist(["192.168.0.104", "10.0.0.2"]),
            ["192.168.0.104", "10.0.0.2"],
        )

    def test_rejects_non_ipv4_and_malformed_addresses(self):
        for value in ("2001:db8::1", "192.168.0", "999.1.1.1"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "valid IPv4"):
                validate_ipv4_allowlist([value])

    def test_rejects_duplicate_ipv4_addresses(self):
        with self.assertRaisesRegex(ValueError, "unique"):
            validate_ipv4_allowlist(["192.168.0.104", "192.168.0.104"])

    def test_enforces_allowlist_size_limit(self):
        allowed = ["192.168.1." + str(i) for i in range(1, MAX_ALLOWED_CLIENTS + 1)]
        self.assertEqual(len(validate_ipv4_allowlist(allowed)), MAX_ALLOWED_CLIENTS)
        with self.assertRaisesRegex(ValueError, "At most"):
            validate_ipv4_allowlist(allowed + ["192.168.1.20"])


if __name__ == "__main__":
    unittest.main()
