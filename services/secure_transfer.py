import mimetypes
from pathlib import Path

from cryptography.exceptions import InvalidTag
from PIL import Image

from crypto.encryption import decrypt_bytes, encrypt_bytes
from crypto.hashing import sha256_bytes
from crypto.key_derivation import derive_aes_key
from crypto.key_exchange import (
    exchange_shared_secret,
    generate_key_pair,
    load_private_key,
    load_public_key,
    serialize_public_key,
)
from models.secure_package import SecurePackage
from stego.embed import calculate_capacity_bytes, embed_payload_in_png
from stego.extract import extract_payload_from_png
from utils.file_io import read_bytes, write_bytes

SUPPORTED_SECRET_SUFFIXES = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp"}
SUPPORTED_COVER_SUFFIXES = {".png"}
PACKAGE_SUFFIXES = {".ssimg"}
MESSAGE_PAYLOAD_NAME = "hidden_message.txt"


def validate_image_file(path: str, allowed_suffixes: set[str]) -> None:
    ensure_input_file(path, "Selected file")
    suffix = Path(path).suffix.lower()
    if suffix not in allowed_suffixes:
        allowed_text = ", ".join(sorted(allowed_suffixes))
        raise ValueError(f"Unsupported file type. Allowed types: {allowed_text}")

    with Image.open(path) as image:
        image.verify()


def _detect_mime_type(path: str) -> str:
    return mimetypes.guess_type(path)[0] or "application/octet-stream"


def ensure_input_file(path: str, label: str) -> None:
    if not path:
        raise ValueError(f"{label} is required.")
    if not Path(path).is_file():
        raise ValueError(f"{label} was not found: {path}")


def ensure_output_path(path: str, label: str) -> None:
    if not path:
        raise ValueError(f"{label} is required.")


def ensure_output_suffix(path: str, allowed_suffixes: set[str], label: str) -> None:
    ensure_output_path(path, label)
    if not any(path.lower().endswith(suffix) for suffix in allowed_suffixes):
        allowed_text = ", ".join(sorted(allowed_suffixes))
        raise ValueError(f"{label} must use one of these extensions: {allowed_text}")


def _build_encrypted_package(
    payload_bytes: bytes,
    receiver_public_key_path: str,
    payload_kind: str,
    original_name: str,
    mime_type: str,
) -> SecurePackage:
    ensure_input_file(receiver_public_key_path, "Receiver public key")
    original_hash = sha256_bytes(payload_bytes)
    sender_private_key, sender_public_key = generate_key_pair()
    receiver_public_key = load_public_key(read_bytes(receiver_public_key_path))
    shared_secret = exchange_shared_secret(sender_private_key, receiver_public_key)
    aes_key = derive_aes_key(shared_secret)

    nonce, ciphertext = encrypt_bytes(payload_bytes, aes_key)
    return SecurePackage(
        version=1,
        payload_kind=payload_kind,
        sender_public_key_pem=serialize_public_key(sender_public_key),
        original_name=original_name,
        original_sha256=original_hash,
        mime_type=mime_type,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def build_secure_package(secret_image_path: str, receiver_public_key_path: str) -> SecurePackage:
    validate_image_file(secret_image_path, SUPPORTED_SECRET_SUFFIXES)
    image_bytes = read_bytes(secret_image_path)
    return _build_encrypted_package(
        payload_bytes=image_bytes,
        receiver_public_key_path=receiver_public_key_path,
        payload_kind="image",
        original_name=Path(secret_image_path).name,
        mime_type=_detect_mime_type(secret_image_path),
    )


def build_message_package(secret_message: str, receiver_public_key_path: str) -> SecurePackage:
    if not secret_message.strip():
        raise ValueError("Secret message is required.")
    return _build_encrypted_package(
        payload_bytes=secret_message.encode("utf-8"),
        receiver_public_key_path=receiver_public_key_path,
        payload_kind="message",
        original_name=MESSAGE_PAYLOAD_NAME,
        mime_type="text/plain; charset=utf-8",
    )


def save_secure_package(secret_image_path: str, receiver_public_key_path: str, output_path: str) -> SecurePackage:
    ensure_output_suffix(output_path, PACKAGE_SUFFIXES, "Encrypted file output")
    package = build_secure_package(secret_image_path, receiver_public_key_path)
    write_bytes(output_path, package.to_bytes())
    return package


def decrypt_secure_package(package_bytes: bytes, receiver_private_key_path: str) -> tuple[bytes, SecurePackage, str]:
    ensure_input_file(receiver_private_key_path, "Receiver private key")
    package = SecurePackage.from_bytes(package_bytes)
    receiver_private_key = load_private_key(read_bytes(receiver_private_key_path))
    sender_public_key = load_public_key(package.sender_public_key_pem)
    shared_secret = exchange_shared_secret(receiver_private_key, sender_public_key)
    aes_key = derive_aes_key(shared_secret)

    try:
        plaintext = decrypt_bytes(package.ciphertext, aes_key, package.nonce)
    except InvalidTag as error:
        raise ValueError(
            "Decryption failed. The selected private key does not match, or the encrypted/stego file was modified."
        ) from error
    restored_hash = sha256_bytes(plaintext)
    return plaintext, package, restored_hash


def restore_package_to_image(package_path: str, receiver_private_key_path: str, output_path: str) -> tuple[SecurePackage, str]:
    ensure_input_file(package_path, "Encrypted file")
    ensure_output_suffix(output_path, SUPPORTED_SECRET_SUFFIXES, "Restored image output")
    plaintext, package, restored_hash = decrypt_secure_package(read_bytes(package_path), receiver_private_key_path)
    validate_image_extension(package.original_name)
    write_bytes(output_path, plaintext)
    return package, restored_hash


def validate_image_extension(file_name: str) -> None:
    suffix = Path(file_name).suffix.lower()
    if suffix not in SUPPORTED_SECRET_SUFFIXES:
        raise ValueError("The decrypted payload is not a supported image type.")


def hide_package_in_cover(secret_image_path: str, receiver_public_key_path: str, cover_image_path: str, output_stego_path: str) -> SecurePackage:
    ensure_output_suffix(output_stego_path, SUPPORTED_COVER_SUFFIXES, "Stego-image output")
    validate_image_file(cover_image_path, SUPPORTED_COVER_SUFFIXES)
    package = build_secure_package(secret_image_path, receiver_public_key_path)
    embed_payload_in_png(cover_image_path, package.to_bytes(), output_stego_path)
    return package


def hide_message_in_cover(secret_message: str, receiver_public_key_path: str, cover_image_path: str, output_stego_path: str) -> SecurePackage:
    ensure_output_suffix(output_stego_path, SUPPORTED_COVER_SUFFIXES, "Stego-image output")
    validate_image_file(cover_image_path, SUPPORTED_COVER_SUFFIXES)
    package = build_message_package(secret_message, receiver_public_key_path)
    embed_payload_in_png(cover_image_path, package.to_bytes(), output_stego_path)
    return package


def extract_package_from_stego(stego_image_path: str) -> bytes:
    ensure_input_file(stego_image_path, "Stego image")
    return extract_payload_from_png(stego_image_path)


def extract_and_decrypt_payload(stego_image_path: str, receiver_private_key_path: str) -> tuple[bytes, SecurePackage, str]:
    package_bytes = extract_package_from_stego(stego_image_path)
    return decrypt_secure_package(package_bytes, receiver_private_key_path)


def extract_and_restore_image(stego_image_path: str, receiver_private_key_path: str, output_path: str) -> tuple[SecurePackage, str]:
    ensure_output_suffix(output_path, SUPPORTED_SECRET_SUFFIXES, "Restored image output")
    plaintext, package, restored_hash = extract_and_decrypt_payload(stego_image_path, receiver_private_key_path)
    if package.payload_kind != "image":
        raise ValueError("The hidden payload is a message, not an image.")
    validate_image_extension(package.original_name)
    write_bytes(output_path, plaintext)
    return package, restored_hash


def extract_message_from_stego(stego_image_path: str, receiver_private_key_path: str) -> tuple[str, SecurePackage, str]:
    plaintext, package, restored_hash = extract_and_decrypt_payload(stego_image_path, receiver_private_key_path)
    if package.payload_kind != "message":
        raise ValueError("The hidden payload is an image, not a message.")
    return plaintext.decode("utf-8"), package, restored_hash


def estimate_cover_capacity(cover_image_path: str) -> int:
    validate_image_file(cover_image_path, SUPPORTED_COVER_SUFFIXES)
    return calculate_capacity_bytes(cover_image_path)


def estimate_stego_requirements(secret_image_path: str, receiver_public_key_path: str, cover_image_path: str) -> tuple[int, int]:
    package = build_secure_package(secret_image_path, receiver_public_key_path)
    capacity = estimate_cover_capacity(cover_image_path)
    return len(package.to_bytes()), capacity


def estimate_message_stego_requirements(secret_message: str, receiver_public_key_path: str, cover_image_path: str) -> tuple[int, int]:
    package = build_message_package(secret_message, receiver_public_key_path)
    capacity = estimate_cover_capacity(cover_image_path)
    return len(package.to_bytes()), capacity
