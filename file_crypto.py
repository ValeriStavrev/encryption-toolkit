"""Password-based AES-256-GCM file encryption (version 1 format).

File layout: MAGIC (8 bytes) | random salt (16) | random nonce (12)
             | ciphertext (any length) | GCM authentication tag (16).
The full header is authenticated as associated data. Files are streamed
in chunks, and an output is published only after encryption or authentication
finishes successfully. Original input files are never modified.

Security note: use established cryptography primitives; never implement AES
or Scrypt yourself. This is a learning project, not security-audited software.
"""

import os
from pathlib import Path
import shutil
import tempfile
from typing import Callable

MAGIC = b"MYENCv1\x00"
SALT_LENGTH = 16
NONCE_LENGTH = 12
TAG_LENGTH = 16
HEADER_LENGTH = len(MAGIC) + SALT_LENGTH + NONCE_LENGTH
CHUNK_SIZE = 256 * 1024
# GCM is not intended for arbitrarily large messages under one nonce.
MAX_FILE_SIZE = 32 * 1024**3  # 32 GiB per operation; well below GCM's limit.

ProgressCallback = Callable[[int], None]


def _dependencies():
    """Import only when needed; Caesar tab still works without dependency."""
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError as exc:
        raise RuntimeError(
            "Secure file encryption requires 'cryptography'. "
            "Run: py -m pip install -r requirements.txt"
        ) from exc
    return InvalidTag, Cipher, algorithms, modes, Scrypt


def _validate(source: str | os.PathLike, destination: str | os.PathLike,
              password: str) -> tuple[Path, Path]:
    if not isinstance(password, str) or not password:
        raise ValueError("Enter a non-empty password.")
    src, dest = Path(source), Path(destination)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    if src.resolve() == dest.resolve():
        raise ValueError("The input and output paths must be different.")
    if dest.exists() or dest.is_symlink():
        raise FileExistsError(f"Output file already exists: {dest}. Choose another name.")
    if not dest.parent.is_dir():
        raise FileNotFoundError(f"Output folder not found: {dest.parent}")
    return src, dest


def _key_from_password(password: str, salt: bytes, Scrypt) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def _report(progress: ProgressCallback | None, count: int, total: int) -> None:
    if progress is not None:
        progress(min(99, (count * 99 // max(1, total))))


def _publish(temp: Path, destination: Path) -> None:
    """Publish verified complete output without overwriting any existing file.

    A hard link is atomic on filesystems supporting it, including NTFS.
    For other filesystems, exclusive creation followed by copy is a fallback.
    """
    try:
        os.link(temp, destination)
    except FileExistsError:
        raise FileExistsError(f"Output file already exists: {destination}. Choose another name.") from None
    except OSError:
        # This fallback still never overwrites an existing destination.
        created = False
        try:
            with destination.open("xb") as output:
                created = True
                with temp.open("rb") as ready:
                    shutil.copyfileobj(ready, output, length=CHUNK_SIZE)
        except Exception:
            if created:
                destination.unlink(missing_ok=True)
            raise


def _temporary_output(folder: Path) -> Path:
    fd, filename = tempfile.mkstemp(prefix=".myenc-", suffix=".tmp", dir=folder)
    os.close(fd)
    return Path(filename)


def encrypt_file(source: str | os.PathLike, destination: str | os.PathLike,
                 password: str, progress: ProgressCallback | None = None) -> None:
    """Encrypt a file to a new .enc file, preserving the source unchanged.

    Existing destinations are never intentionally overwritten. Progress is
    reported from 0..100, with 100 meaning the output is fully published.
    """
    src, dest = _validate(source, destination, password)
    _, Cipher, algorithms, modes, Scrypt = _dependencies()
    size = src.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError("File is too large (32 GiB maximum).")
    if progress:
        progress(0)
    salt, nonce = os.urandom(SALT_LENGTH), os.urandom(NONCE_LENGTH)
    header = MAGIC + salt + nonce
    key = _key_from_password(password, salt, Scrypt)
    worker = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    worker.authenticate_additional_data(header)
    temp = _temporary_output(dest.parent)
    try:
        with src.open("rb") as incoming, temp.open("wb") as outgoing:
            outgoing.write(header)
            processed = 0
            while part := incoming.read(CHUNK_SIZE):
                processed += len(part)
                outgoing.write(worker.update(part))
                _report(progress, processed, size)
            outgoing.write(worker.finalize())
            outgoing.write(worker.tag)
        _publish(temp, dest)
        if progress:
            progress(100)
    finally:
        temp.unlink(missing_ok=True)


def decrypt_file(source: str | os.PathLike, destination: str | os.PathLike,
                 password: str, progress: ProgressCallback | None = None) -> None:
    """Decrypt and authenticate a .enc file; reject wrong password/tampering.

    All plaintext goes to an unadvertised temporary file until the GCM tag is
    verified. On failure no decrypted result is published at the chosen path.
    """
    src, dest = _validate(source, destination, password)
    InvalidTag, Cipher, algorithms, modes, Scrypt = _dependencies()
    size = src.stat().st_size
    if size < HEADER_LENGTH + TAG_LENGTH:
        raise ValueError("Not a valid encrypted file: file is too short.")
    body_size = size - HEADER_LENGTH - TAG_LENGTH
    if body_size > MAX_FILE_SIZE:
        raise ValueError("File is too large (32 GiB maximum).")
    with src.open("rb") as incoming:
        header = incoming.read(HEADER_LENGTH)
        if not header.startswith(MAGIC):
            raise ValueError("Unrecognized encrypted file format (expected My Encryption Tool v1).")
        salt = header[len(MAGIC):len(MAGIC) + SALT_LENGTH]
        nonce = header[-NONCE_LENGTH:]
        incoming.seek(-TAG_LENGTH, os.SEEK_END)
        tag = incoming.read(TAG_LENGTH)
        incoming.seek(HEADER_LENGTH)
        if progress:
            progress(0)
        key = _key_from_password(password, salt, Scrypt)
        worker = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        worker.authenticate_additional_data(header)
        temp = _temporary_output(dest.parent)
        try:
            with temp.open("wb") as outgoing:
                remaining = body_size
                processed = 0
                while remaining:
                    part = incoming.read(min(CHUNK_SIZE, remaining))
                    if not part:
                        raise ValueError("Encrypted file is incomplete.")
                    outgoing.write(worker.update(part))
                    remaining -= len(part)
                    processed += len(part)
                    _report(progress, processed, body_size)
                try:
                    outgoing.write(worker.finalize())
                except InvalidTag:
                    raise ValueError("Wrong password, or the encrypted file was damaged/modified.") from None
            _publish(temp, dest)
            if progress:
                progress(100)
        finally:
            temp.unlink(missing_ok=True)
