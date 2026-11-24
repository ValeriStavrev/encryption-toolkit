# My Encryption Tool — Development Progress

## Level 4: SHA-256 Hashing, File Integrity & Secure Password Generation

**Current completion: 100%**

`████████████████████ 100%`

- [x] **0%** — Level 4 started
- [x] **20%** — Reviewed existing Level 3 code and established new module/test structure
- [x] **40%** — Implemented standard-library SHA-256 hashing and secure password generation
- [x] **60%** — Built fourth Tkinter tab with text hashing, file hashing, checksum verification and password generation
- [x] **80%** — Added streamed background hashing, progress reporting, clear validation and clipboard copy
- [x] **90%** — 63 unit tests passed; GUI tested at 1060×760 and 900×700; fixed-size tab selection verified
- [x] **100%** — Documentation updated and distributable ZIP archives created

### Test results

- **63 automated tests passed** (13 Caesar, 12 cryptanalysis, 16 file encryption, 22 integrity/password tests).
- GUI smoke test verified text SHA-256, secure password generation, file SHA-256 verification, 4 equal-sized navigation buttons, and minimum window sizing.
- File hashing handles large binary files without reading them fully into memory.

### Security notes

SHA-256 is a hash, **not** encryption. Expected checksums must come from a trusted source to give meaningful authenticity assurance. Generated passwords use Python's `secrets` module; copied passwords may be visible to clipboard-history tools. Keep backup copies of important encrypted files; the project has not undergone independent security review.

---

## Previously completed

- [x] **Level 1:** Caesar cipher with responsive dark-themed Tkinter UI and progress bar
- [x] **Level 2:** Password-based AES-256-GCM file encryption/decryption with Scrypt, tamper detection and file protection
- [x] **Level 3:** Brute-force Caesar cryptanalysis, n-gram rankings, clear score disclaimers, tab sizing fix, 47 passing tests
