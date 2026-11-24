"""Tests for Level 4 cryptographic utilities."""
import hashlib
import string
import tempfile
import unittest
from pathlib import Path

from integrity import (generate_password, sha256_file, sha256_text,
                       validate_checksum, verify_checksum, LOWERCASE,
                       UPPERCASE, DIGITS, SYMBOLS)


class TextHashTests(unittest.TestCase):
    def test_known_sha256(self):
        self.assertEqual(sha256_text("abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_empty_and_unicode(self):
        for text in ("", "Здравей 🌍", "Hello\nWorld", "a "):
            self.assertEqual(sha256_text(text), hashlib.sha256(text.encode("utf-8")).hexdigest())

    def test_changed_character_changes_hash(self):
        self.assertNotEqual(sha256_text("hello"), sha256_text("Hello"))

    def test_invalid_text(self):
        with self.assertRaises(TypeError):
            sha256_text(b"bytes")


class FileHashTests(unittest.TestCase):
    def test_empty_binary_and_large_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.bin"
            for data in (b"", bytes(range(256)) * 12, b"A" * (3 * 1024 * 1024 + 123)):
                path.write_bytes(data)
                progress = []
                self.assertEqual(sha256_file(path, progress.append), hashlib.sha256(data).hexdigest())
                self.assertEqual(progress[0], 0)
                self.assertEqual(progress[-1], 100)
                self.assertEqual(progress, sorted(progress))

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                sha256_file(Path(tmp) / "missing.txt")

    def test_modified_file_fails_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.txt"
            path.write_text("hello")
            original = sha256_file(path)
            path.write_text("hello!")
            self.assertFalse(verify_checksum(sha256_file(path), original))


class ChecksumTests(unittest.TestCase):
    def test_accept_uppercase_with_spaces(self):
        digest = sha256_text("hello")
        self.assertEqual(validate_checksum("  " + digest.upper() + "\n"), digest)
        self.assertTrue(verify_checksum(digest, digest.upper()))

    def test_bad_checksums(self):
        for invalid in ("", "123", "Z" * 64, "a" * 65, 22):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_checksum(invalid)

    def test_different_checksums(self):
        self.assertFalse(verify_checksum(sha256_text("a"), sha256_text("b")))


class PasswordTests(unittest.TestCase):
    def test_length_and_groups(self):
        for length in (8, 12, 20, 128):
            password = generate_password(length)
            self.assertEqual(len(password), length)
            for group in (LOWERCASE, UPPERCASE, DIGITS, SYMBOLS):
                self.assertTrue(any(ch in group for ch in password))

    def test_only_digits(self):
        self.assertTrue(all(ch in DIGITS for ch in generate_password(16, lowercase=False, uppercase=False, symbols=False)))

    def test_single_group(self):
        self.assertTrue(all(ch in LOWERCASE for ch in generate_password(8, uppercase=False, digits=False, symbols=False)))

    def test_invalid_length(self):
        for bad in (7, 129, 10.5, "20", True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                generate_password(bad)

    def test_no_groups(self):
        with self.assertRaises(ValueError):
            generate_password(12, lowercase=False, uppercase=False, digits=False, symbols=False)

    def test_randomness(self):
        self.assertNotEqual(generate_password(24), generate_password(24))


if __name__ == "__main__":
    unittest.main()
