from crypto.hashing import sha256_bytes
from crypto.key_exchange import load_private_key, serialize_public_key, public_key_from_private_key


def fingerprint_public_key(public_key_pem: bytes) -> str:
    digest = sha256_bytes(public_key_pem).upper()
    return ":".join(digest[index:index + 2] for index in range(0, len(digest), 2))


def fingerprint_private_key(private_key_pem: bytes) -> str:
    private_key = load_private_key(private_key_pem)
    public_key_pem = serialize_public_key(public_key_from_private_key(private_key))
    return fingerprint_public_key(public_key_pem)
