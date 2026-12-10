import hashlib


def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
    algo = algorithm.lower()
    if algo == "md5":
        h = hashlib.md5()
    elif algo == "sha512":
        h = hashlib.sha512()
    else:
        h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def verify_integrity(data: bytes, expected_hash: str, algorithm: str = "sha256") -> bool:
    actual = hash_bytes(data, algorithm=algorithm).strip().lower()
    expected = expected_hash.strip().lower()
    return actual == expected