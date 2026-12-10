import base64
import json
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC_HEADER = b"CDRP01\x00\x01"
ITERATIONS = 200_000


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key for AES-256
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_payload(data: bytes, key_k: str, item_type: str = "text", filename: str = "secret.txt") -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    derived_key = _derive_key(key_k, salt)

    metadata = json.dumps({"type": item_type, "filename": filename}).encode("utf-8")
    aesgcm = AESGCM(derived_key)
    ciphertext = aesgcm.encrypt(nonce, data, associated_data=metadata)

    package = {
        "meta": base64.b64encode(metadata).decode("ascii"),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    body = json.dumps(package).encode("utf-8")
    return MAGIC_HEADER + body


def decrypt_payload(blob: bytes, key_k: str) -> tuple[bytes, dict]:
    if not blob.startswith(MAGIC_HEADER):
        raise ValueError("Invalid CryptoDrop file format.")

    try:
        body = blob[len(MAGIC_HEADER):]
        package = json.loads(body.decode("utf-8"))
        metadata = json.loads(base64.b64decode(package["meta"]).decode("utf-8"))
        salt = base64.b64decode(package["salt"])
        nonce = base64.b64decode(package["nonce"])
        ciphertext = base64.b64decode(package["ciphertext"])
    except Exception as exc:
        raise ValueError("Corrupted or tampered CryptoDrop container.") from exc

    derived_key = _derive_key(key_k, salt)
    aesgcm = AESGCM(derived_key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=json.dumps(metadata).encode("utf-8"))
    except Exception as exc:
        raise ValueError("Wrong key or data was modified.") from exc

    return plaintext, metadata