"""Educational Caesar cipher implementation.

Only the ASCII letters A–Z and a–z are shifted. Digits, whitespace,
punctuation, and non-English letters are left exactly as they are.

WARNING: A Caesar cipher is not secure encryption for real secrets.
"""

from functools import lru_cache
import string


MIN_KEY = 1
MAX_KEY = 25


def validate_key(key: int) -> None:
    """Raise a helpful error unless *key* is an integer from 1 through 25."""
    if type(key) is not int:  # Reject bool, which Python otherwise treats as int.
        raise TypeError("The encryption key must be a whole number from 1 to 25.")
    if not MIN_KEY <= key <= MAX_KEY:
        raise ValueError("The encryption key must be between 1 and 25.")


@lru_cache(maxsize=50)
def _translation_table(shift: int) -> dict[int, int]:
    """Build and cache a letter-only translation table for a given shift."""
    alphabet = string.ascii_lowercase + string.ascii_uppercase
    rotated = (
        string.ascii_lowercase[shift % 26 :] + string.ascii_lowercase[: shift % 26]
        + string.ascii_uppercase[shift % 26 :] + string.ascii_uppercase[: shift % 26]
    )
    return str.maketrans(alphabet, rotated)


def _transform(text: str, key: int, decrypt: bool) -> str:
    if not isinstance(text, str):
        raise TypeError("The message must be text (a string).")
    validate_key(key)
    shift = -key if decrypt else key
    return text.translate(_translation_table(shift))


def encrypt_text(text: str, key: int) -> str:
    """Encrypt *text* by shifting English letters forward by *key*."""
    return _transform(text, key, decrypt=False)


def decrypt_text(text: str, key: int) -> str:
    """Decrypt *text* by shifting English letters backward by *key*."""
    return _transform(text, key, decrypt=True)
