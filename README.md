# Secure File Storage (AES-GCM)

Simple CLI tool to encrypt/decrypt files using AES-GCM with a password-derived key (PBKDF2 + SHA256).

## Requirements
- Python 3.8+
- pip install cryptography

## Usage
Encrypt:
`python secure_store.py encrypt path/to/file [-o out.enc]`

Decrypt:
`python secure_store.py decrypt path/to/file.enc [-o out.file]`

## Notes
- File format stores KDF salt & nonce securely in header.
- Use a strong password. Do not lose it — decryption requires the same password.
- For grading: include sample.txt, sample.txt.enc, sample.txt.dec and SHA256 checksums.
