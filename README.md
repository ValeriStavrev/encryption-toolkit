# My Encryption Tool — Python Cryptography Lab

A beginner-friendly **four-tab** Python 3 + Tkinter desktop application. Level 4 adds SHA-256 hashing, checksum verification, and a secure password generator. The app works locally; files and messages are not uploaded.

## Start in VS Code (Windows)

1. Open the folder containing `main.py` in VS Code.
2. In the terminal, install the dependency for **Level 2**:

   ```powershell
   py -m pip install -r requirements.txt
   ```

3. Launch:

   ```powershell
   py main.py
   ```

4. Run all automated tests:

   ```powershell
   py -m unittest discover -s tests -v
   ```

`cryptography` is the only third-party package used (for AES-GCM and Scrypt); Level 4 uses Python's built-in `hashlib` and `secrets` modules. If `py` doesn't work, try `python`. On Linux, Tkinter may need a system `python3-tk` package.

### Upgrade an earlier copy

Close the application and **back up the folder first**. Extract the **Level 4 Update ZIP**, then copy its files and `tests/` directory into the folder **containing your current working `main.py`**. Replace matching files and merge `tests`. Keep your existing `secret.txt`, `.enc` files, and any other personal data; do not create a nested project directory by mistake. Level 1, 2 and 3 modules are unchanged.

## Tabs

### 1. Caesar Cipher (Learning)

Enter text, choose a key between 1–25 and click **Encrypt** or **Decrypt**. The cipher preserves capitalization, whitespace, numbers and symbols. Example: `Hello` with key `3` becomes `Khoor`. **Not secure for real secrets.**

### 2. Secure File Encryption

Uses password-derived keys (Scrypt) and authenticated AES-256-GCM encryption.

- Choose a file, enter a strong password twice, click **Encrypt File**, and save to a new name like `secret.txt.enc`.
- To decrypt, select the `.enc` file, enter the same password (no confirmation required), click **Decrypt File**, and choose a new filename.
- It does not overwrite existing files, and preserves your original input file. Lost passwords cannot be recovered.

The app has **not** been independently security-audited. Maintain backups of important files.

### 3. Brute-Force Lab

Try all 25 nonzero Caesar keys and view possible decrypted messages, ranked by an English-language heuristic using letter frequencies, common words, bigrams and trigrams. `KHOOR ZRUOG` should include `HELLO WORLD` at key 3. Scores are **not probabilities or accuracy percentages** and can be unreliable with short or non-English text. This lab does **not** attack AES or passwords.

### 4. Hashing & Passwords (Level 4)

**SHA-256 of text**

1. Enter text, e.g. `abc`.
2. Click **Hash text**.
3. The 64-digit hexadecimal SHA-256 hash for `abc` is:

   `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`

Text is encoded as UTF-8; changing capitalization or whitespace changes the hash. Empty text is allowed (and hashes to a defined value).

**File SHA-256 and integrity checking**

1. Click **Browse**, select any file, and click **Hash file**. Large files are processed in chunks with a progress bar.
2. To verify, obtain the expected SHA-256 checksum **from a trusted source** (e.g. the software publisher's official download page). Paste its 64-character hexadecimal value into the expected-hash box.
3. Click **Verify checksum**. The status says **MATCH** if equal or **MISMATCH** if different. The field can be uppercase or lowercase. Invalid expected hashes are rejected. Verification always recalculates the file hash, rather than trusting an old result. Do not edit a file while hashing it.

Scroll down within this tab if the file result or progress is below the window. You can also change one character in a *practice* file, hash again, and observe that its digest changes. A matching checksum does **not** authenticate a file unless the expected hash came from a trusted source. SHA-256 is a **hash function, not encryption**, and you cannot decrypt it.

**Secure password generator**

1. Choose a length between **8 and 128** (20 characters by default).
2. Choose character categories: lowercase, uppercase, digits, symbols.
3. Click **Generate**. It uses `secrets`, includes at least one character from every enabled category, and shuffles with cryptographically secure randomness.
4. Click **Copy** if needed. Be mindful that copied passwords may remain in clipboard history; store important passwords in a password manager. For strong passwords, keep all four categories enabled and use a long length.

## Files

| File | Purpose |
|---|---|
| `main.py` | All four graphical tabs and background processing |
| `cipher.py` | Caesar cipher |
| `file_crypto.py` | Scrypt + AES-256-GCM file encryption |
| `cryptanalysis.py` | Caesar brute-force candidates and ranking |
| `integrity.py` | SHA-256 text/file hashing, checksum comparisons, password generation |
| `tests/` | Automated tests for all four modules |
| `PROGRESS.md` | Milestone tracking |
| `requirements.txt` | Third-party dependency for Level 2 |

## Security and educational scope

- Do **not** use Caesar cipher for secrets.
- SHA-256 checksums detect changes, but do not alone prove authenticity.
- For password storage in applications, use a dedicated password-hashing scheme such as Argon2id or scrypt with unique salts—not plain SHA-256.
- This code is an educational project and is not an independently audited security product.
