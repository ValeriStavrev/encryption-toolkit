"""Secure file encryption integration tests, using real Scrypt and AES-GCM."""

from pathlib import Path
import os
import tempfile
import unittest

from file_crypto import (HEADER_LENGTH, MAGIC, TAG_LENGTH, CHUNK_SIZE,
                         decrypt_file, encrypt_file)


class FileCryptographyTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.base = Path(self.work.name)
        self.input = self.base / "original.bin"
        self.enc = self.base / "encrypted.enc"
        self.out = self.base / "restored.bin"
        self.password = "Correct Horse Battery Staple 🔒 long passphrase"

    def _round_trip(self, content):
        self.input.write_bytes(content)
        reports_encrypt, reports_decrypt = [], []
        encrypt_file(self.input, self.enc, self.password, reports_encrypt.append)
        self.assertEqual(self.input.read_bytes(), content)
        self.assertNotEqual(self.enc.read_bytes(), content)
        self.assertTrue(self.enc.read_bytes().startswith(MAGIC))
        decrypt_file(self.enc, self.out, self.password, reports_decrypt.append)
        self.assertEqual(self.out.read_bytes(), content)
        self.assertEqual(reports_encrypt[0], 0)
        self.assertEqual(reports_encrypt[-1], 100)
        self.assertEqual(reports_decrypt[0], 0)
        self.assertEqual(reports_decrypt[-1], 100)

    def test_small_text(self):
        self._round_trip(b"Hello World! 123\\nThis is secret.")

    def test_binary_content(self):
        self._round_trip(bytes(range(256)) * 9)

    def test_empty_file(self):
        self._round_trip(b"")

    def test_unicode_password(self):
        self._round_trip("Здравей, 🌻!".encode())

    def test_large_file_streamed_in_chunks(self):
        self._round_trip(os.urandom(CHUNK_SIZE * 11 + 311))

    def test_wrong_password_no_output_or_temp_files(self):
        self.input.write_bytes(b"private message")
        encrypt_file(self.input, self.enc, self.password)
        with self.assertRaisesRegex(ValueError, "Wrong password"):
            decrypt_file(self.enc, self.out, "incorrect")
        self.assertFalse(self.out.exists())
        self.assertFalse(list(self.base.glob(".myenc-*.tmp")))
        self.assertEqual(self.input.read_bytes(), b"private message")

    def test_tampered_ciphertext_detected(self):
        self.input.write_bytes(b"important secret data")
        encrypt_file(self.input, self.enc, self.password)
        data = bytearray(self.enc.read_bytes())
        data[HEADER_LENGTH] ^= 0x01
        self.enc.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "Wrong password"):
            decrypt_file(self.enc, self.out, self.password)
        self.assertFalse(self.out.exists())

    def test_tampered_tag_detected(self):
        self.input.write_bytes(b"important secret data")
        encrypt_file(self.input, self.enc, self.password)
        data = bytearray(self.enc.read_bytes())
        data[-1] ^= 0x01
        self.enc.write_bytes(data)
        with self.assertRaises(ValueError):
            decrypt_file(self.enc, self.out, self.password)
        self.assertFalse(self.out.exists())

    def test_tampered_header_detected(self):
        self.input.write_bytes(b"important secret data")
        encrypt_file(self.input, self.enc, self.password)
        data = bytearray(self.enc.read_bytes())
        data[len(MAGIC) + 1] ^= 0x01
        self.enc.write_bytes(data)
        with self.assertRaises(ValueError):
            decrypt_file(self.enc, self.out, self.password)
        self.assertFalse(self.out.exists())

    def test_missing_and_invalid_header(self):
        self.enc.write_bytes(b"garbage")
        with self.assertRaisesRegex(ValueError, "too short"):
            decrypt_file(self.enc, self.out, self.password)
        self.enc.write_bytes(b"garbage!" + bytes(HEADER_LENGTH + TAG_LENGTH))
        with self.assertRaisesRegex(ValueError, "Unrecognized"):
            decrypt_file(self.enc, self.out, self.password)

    def test_existing_destination_not_overwritten(self):
        self.input.write_bytes(b"original")
        self.enc.write_bytes(b"something important")
        with self.assertRaises(FileExistsError):
            encrypt_file(self.input, self.enc, self.password)
        self.assertEqual(self.enc.read_bytes(), b"something important")

    def test_existing_decryption_destination_not_overwritten(self):
        self.input.write_bytes(b"original")
        encrypt_file(self.input, self.enc, self.password)
        self.out.write_bytes(b"preexisting")
        with self.assertRaises(FileExistsError):
            decrypt_file(self.enc, self.out, self.password)
        self.assertEqual(self.out.read_bytes(), b"preexisting")

    def test_input_output_same_file_rejected(self):
        self.input.write_bytes(b"keep me")
        with self.assertRaisesRegex(ValueError, "different"):
            encrypt_file(self.input, self.input, self.password)
        self.assertEqual(self.input.read_bytes(), b"keep me")

    def test_empty_password_rejected(self):
        self.input.write_bytes(b"keep me")
        with self.assertRaisesRegex(ValueError, "non-empty"):
            encrypt_file(self.input, self.enc, "")
        self.assertFalse(self.enc.exists())

    def test_each_encryption_uses_different_randomness(self):
        self.input.write_bytes(b"identical plaintext")
        encrypt_file(self.input, self.enc, self.password)
        other = self.base / "second.enc"
        encrypt_file(self.input, other, self.password)
        self.assertNotEqual(self.enc.read_bytes(), other.read_bytes())
        self.assertEqual(len(self.enc.read_bytes()), HEADER_LENGTH + len(b"identical plaintext") + TAG_LENGTH)

    def test_incorrect_input_does_not_create_file(self):
        with self.assertRaises(FileNotFoundError):
            encrypt_file(self.input, self.enc, self.password)
        self.assertFalse(self.enc.exists())


if __name__ == "__main__":
    unittest.main()
