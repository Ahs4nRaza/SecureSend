from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519


def generate_key_pair() -> tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey]:
    private_key = x25519.X25519PrivateKey.generate()
    return private_key, private_key.public_key()


def serialize_private_key(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def serialize_public_key(public_key: x25519.X25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem_data: bytes) -> x25519.X25519PrivateKey:
    private_key = serialization.load_pem_private_key(pem_data, password=None)
    if not isinstance(private_key, x25519.X25519PrivateKey):
        raise TypeError("Expected an X25519 private key.")
    return private_key


def load_public_key(pem_data: bytes) -> x25519.X25519PublicKey:
    public_key = serialization.load_pem_public_key(pem_data)
    if not isinstance(public_key, x25519.X25519PublicKey):
        raise TypeError("Expected an X25519 public key.")
    return public_key


def exchange_shared_secret(
    private_key: x25519.X25519PrivateKey,
    peer_public_key: x25519.X25519PublicKey,
) -> bytes:
    return private_key.exchange(peer_public_key)


def public_key_from_private_key(private_key: x25519.X25519PrivateKey) -> x25519.X25519PublicKey:
    return private_key.public_key()
