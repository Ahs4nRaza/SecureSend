import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_bytes(plaintext: bytes, key: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_bytes(ciphertext: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
