"""Automated tests; run: python -m unittest discover -s tests -v."""

import unittest

from cipher import decrypt_text, encrypt_text, validate_key


class CaesarCipherTests(unittest.TestCase):
    def test_encrypt_normal_text(self):
        self.assertEqual(encrypt_text("Hello World", 3), "Khoor Zruog")

    def test_decrypt_normal_text(self):
        self.assertEqual(decrypt_text("Khoor Zruog", 3), "Hello World")

    def test_round_trip(self):
        message = "Attack at Dawn! 2026.\nKeep This Line."
        self.assertEqual(decrypt_text(encrypt_text(message, 11), 11), message)

    def test_uppercase_and_lowercase(self):
        self.assertEqual(encrypt_text("AbC xYz", 2), "CdE zAb")

    def test_wrap_around_alphabet(self):
        self.assertEqual(encrypt_text("Zz Yy", 1), "Aa Zz")
        self.assertEqual(decrypt_text("Aa Zz", 1), "Zz Yy")

    def test_numbers_symbols_spaces_newlines_unchanged(self):
        self.assertEqual(
            encrypt_text("1234 !@#$%\t\n .,-_()", 7),
            "1234 !@#$%\t\n .,-_()",
        )

    def test_accented_letters_and_emoji_unchanged(self):
        self.assertEqual(encrypt_text("Café 🌈 Привет", 1), "Dbgé 🌈 Привет")

    def test_empty_input(self):
        self.assertEqual(encrypt_text("", 3), "")
        self.assertEqual(decrypt_text("", 3), "")

    def test_invalid_keys_outside_range(self):
        for key in (-1, 0, 26, 100):
            with self.subTest(key=key), self.assertRaises(ValueError):
                encrypt_text("Hello", key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                decrypt_text("Hello", key)

    def test_invalid_key_types(self):
        for key in ("3", 3.5, None, True, False, [3]):
            with self.subTest(key=key), self.assertRaises(TypeError):
                encrypt_text("Hello", key)

    def test_invalid_input_type(self):
        with self.assertRaises(TypeError):
            encrypt_text(None, 3)
        with self.assertRaises(TypeError):
            decrypt_text(123, 3)

    def test_every_key_decrypts_to_original(self):
        text = "AbC-XyZ 908!\n🔒 Zażółć"
        for key in range(1, 26):
            with self.subTest(key=key):
                self.assertEqual(decrypt_text(encrypt_text(text, key), key), text)
                validate_key(key)

    def test_long_message(self):
        text = ("Hello World! 12345.\n" * 60_000) + "END"
        result = encrypt_text(text, 23)
        self.assertEqual(len(result), len(text))
        self.assertNotEqual(result, text)
        self.assertEqual(decrypt_text(result, 23), text)


if __name__ == "__main__":
    unittest.main()
