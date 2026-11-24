"""Level 4: SHA-256 checksums and cryptographically secure password generation.

This module uses only Python's standard library. Hashes are *not* encryption;
use a checksum from a trusted source when verifying downloaded files.
"""

import hashlib
import hmac
import secrets
import string
from pathlib import Path
from typing import Callable

FILE_CHUNK_SIZE = 1024 * 1024


def sha256_text(text: str) -> str:
    """SHA-256 of UTF-8 encoded text; preserves exact whitespace and case."""
    if not isinstance(text, str):
        raise TypeError("Text must be a string.")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str | Path, progress: Callable[[int], None] | None = None) -> str:
    """Hash a file without loading it all into RAM. Progress is 0..100."""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"File does not exist: {source}")
    size = source.stat().st_size
    digest = hashlib.sha256()
    processed = 0
    if progress is not None:
        progress(0)
    with source.open("rb") as handle:
        while block := handle.read(FILE_CHUNK_SIZE):
            digest.update(block)
            processed += len(block)
            if progress is not None:
                progress(min(100, processed * 100 // size))
    if progress is not None:
        progress(100)
    return digest.hexdigest()


def validate_checksum(value: str) -> str:
    """Return normalized SHA-256 hex digest or raise a helpful error."""
    if not isinstance(value, str):
        raise ValueError("Expected checksum must be text.")
    value = value.strip().lower()
    if len(value) != 64 or any(ch not in string.hexdigits.lower() for ch in value):
        raise ValueError("Expected SHA-256 checksum must contain exactly 64 hexadecimal characters.")
    return value


def verify_checksum(actual: str, expected: str) -> bool:
    """Check two SHA-256 hex values in constant-time comparison."""
    return hmac.compare_digest(validate_checksum(actual), validate_checksum(expected))


LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{}?"


def generate_password(length: int = 20, *, lowercase: bool = True,
                      uppercase: bool = True, digits: bool = True,
                      symbols: bool = True) -> str:
    """Generate a password with secrets and at least one of each chosen group."""
    if isinstance(length, bool) or not isinstance(length, int) or not 8 <= length <= 128:
        raise ValueError("Password length must be a whole number between 8 and 128.")
    groups = [alphabet for enabled, alphabet in (
        (lowercase, LOWERCASE), (uppercase, UPPERCASE),
        (digits, DIGITS), (symbols, SYMBOLS),
    ) if enabled]
    if not groups:
        raise ValueError("Choose at least one character group.")
    password = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    password.extend(secrets.choice(alphabet) for _ in range(length - len(password)))
    # Fisher-Yates using a cryptographically secure random index.
    for i in range(len(password) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password[i], password[j] = password[j], password[i]
    return "".join(password)
