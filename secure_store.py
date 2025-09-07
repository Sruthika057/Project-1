#!/usr/bin/env python3
"""
secure_store.py
AES-GCM file encrypt/decrypt with password-based key (PBKDF2).
Usage:
  Encrypt: python secure_store.py encrypt path/to/file
  Decrypt: python secure_store.py decrypt path/to/file.enc
"""

import argparse, os, json, struct, base64, getpass, sys
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Config: tune iterations to balance security vs demo speed
KDF_ITERATIONS = 200_000  # safe default for demo; increase if you want slower derivation
SALT_SIZE = 16
NONCE_SIZE = 12

def derive_key(password: bytes, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password)

def encrypt_file(in_path: str, password: str, out_path: str = None):
    if not os.path.isfile(in_path):
        raise FileNotFoundError(f"Input file not found: {in_path}")
    if out_path is None:
        out_path = in_path + ".enc"

    data = open(in_path, "rb").read()
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password.encode("utf-8"), salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    header = {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "orig_filename": os.path.basename(in_path),
        "kdf_iterations": KDF_ITERATIONS
    }
    header_bytes = json.dumps(header).encode("utf-8")
    with open(out_path, "wb") as f:
        # write 4-byte big-endian header length, then header JSON, then ciphertext
        f.write(struct.pack(">I", len(header_bytes)))
        f.write(header_bytes)
        f.write(ciphertext)

    print(f"[+] Encrypted '{in_path}' -> '{out_path}'")

def decrypt_file(in_path: str, password: str, out_path: str = None):
    if not os.path.isfile(in_path):
        raise FileNotFoundError(f"Input file not found: {in_path}")

    with open(in_path, "rb") as f:
        header_len_bytes = f.read(4)
        if len(header_len_bytes) != 4:
            raise ValueError("File format incorrect or corrupted (header length)")
        header_len = struct.unpack(">I", header_len_bytes)[0]
        header_bytes = f.read(header_len)
        header = json.loads(header_bytes.decode("utf-8"))
        ciphertext = f.read()

    salt = base64.b64decode(header["salt"])
    nonce = base64.b64decode(header["nonce"])
    orig_filename = header.get("orig_filename", "decrypted_output")
    iterations = int(header.get("kdf_iterations", KDF_ITERATIONS))

    # derive key using same iteration count stored in header for reproducibility
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    ).derive(password.encode("utf-8"))

    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as e:
        print("[-] Decryption failed: wrong password or file corrupted.")
        raise

    if out_path is None:
        # avoid overwriting existing file — append .dec
        out_path = orig_filename + ".dec"
        if os.path.exists(out_path):
            base, ext = os.path.splitext(out_path)
            i = 1
            while os.path.exists(f"{base}_{i}{ext}"):
                i += 1
            out_path = f"{base}_{i}{ext}"

    with open(out_path, "wb") as f:
        f.write(plaintext)

    print(f"[+] Decrypted -> '{out_path}'")

def main():
    parser = argparse.ArgumentParser(description="Secure File Storage (AES-GCM) - encrypt/decrypt files with password")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="Encrypt a file")
    enc.add_argument("file", help="Path to input file")
    enc.add_argument("-o", "--out", help="Output encrypted file path (optional)")

    dec = sub.add_parser("decrypt", help="Decrypt a file produced by this tool")
    dec.add_argument("file", help="Path to encrypted .enc file")
    dec.add_argument("-o", "--out", help="Output decrypted file path (optional)")

    args = parser.parse_args()

    if args.command == "encrypt":
        pwd = getpass.getpass("Enter password (will be used to derive AES key): ")
        pwd2 = getpass.getpass("Confirm password: ")
        if pwd != pwd2:
            print("[-] Passwords do not match. Aborting.")
            sys.exit(1)
        encrypt_file(args.file, pwd, args.out)

    elif args.command == "decrypt":
        pwd = getpass.getpass("Enter password to decrypt: ")
        try:
            decrypt_file(args.file, pwd, args.out)
        except Exception as e:
            print("[-] Error during decryption:", e)
            sys.exit(2)

if __name__ == "__main__":
    main()
