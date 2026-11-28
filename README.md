# Encryption Toolkit

A Python desktop application for exploring encryption, cryptanalysis, hashing, and password generation. Built with Tkinter and the `cryptography` library.

![Encryption Toolkit screenshot](screenshots/overview.png)

## Features

- **Caesar Cipher:** Encrypt and decrypt text using shifts of 1–25.
- **Secure File Encryption:** Encrypt and decrypt files with a password using Scrypt and AES-256-GCM. Original files are preserved.
- **Brute-Force Lab:** Try all 25 Caesar keys and rank possible plaintexts using English-text patterns.
- **Hashing & Passwords:** Create SHA-256 text and file hashes, check file integrity, and generate passwords with Python's `secrets` module.

## Run from source

Requires Python 3.10+ with Tkinter. On Windows, open PowerShell in the project folder:

```powershell
py -m pip install -r requirements.txt
py main.py
```

## Windows executable

To build a standalone `.exe` on Windows, run:

```powershell
.\build.ps1
```

The build script installs the Python dependencies and PyInstaller, then creates `dist/EncryptionToolkit.exe`. It uses the included icon and runs without a console window. End users don't need Python installed.

A Windows executable must be built on Windows. GitHub Actions runs the tests and produces a downloadable Windows executable artifact after each push to `main` or a manual workflow run. Tagged builds (`v*`) publish the executable to GitHub Releases.

## Tests

```powershell
py -m unittest discover -s tests -v
```

## Project files

| File | Purpose |
|---|---|
| `main.py` | Tkinter interface and background operations |
| `cipher.py` | Caesar cipher implementation |
| `file_crypto.py` | Password-based file encryption |
| `cryptanalysis.py` | Caesar cryptanalysis and scoring |
| `integrity.py` | SHA-256 and password generation |
| `build.ps1` | Windows executable build script |
| `.github/workflows/windows.yml` | Windows tests, executable builds, and tagged releases |
| `tests/` | Automated tests |

## Security notes

Caesar cipher is educational and provides no meaningful security. Cryptanalysis scores are estimates, not probabilities.

File encryption uses standard cryptographic algorithms but this application has **not been independently security-audited**. Always keep backups and use strong passwords. The encrypted files cannot be recovered if the password is lost.

A SHA-256 checksum is useful for verification only when the expected checksum comes from a trusted source. The Windows executable is not code-signed, so Windows may show an unknown publisher warning.
