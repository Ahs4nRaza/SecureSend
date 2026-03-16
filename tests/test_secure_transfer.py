from pathlib import Path

from PIL import Image
import pytest

from crypto.key_exchange import generate_key_pair, serialize_private_key, serialize_public_key
from services.secure_transfer import (
    decrypt_secure_package,
    extract_and_decrypt_payload,
    hide_package_in_cover,
    hide_message_in_cover,
    restore_package_to_image,
    save_secure_package,
)
from stego.extract import extract_payload_from_png
from utils.file_io import read_bytes, write_bytes


def _save_key_pair(directory: Path) -> tuple[str, str]:
    private_key, public_key = generate_key_pair()
    private_path = directory / "receiver_private.pem"
    public_path = directory / "receiver_public.pem"
    write_bytes(str(private_path), serialize_private_key(private_key))
    write_bytes(str(public_path), serialize_public_key(public_key))
    return str(private_path), str(public_path)


def _create_sample_image(path: Path, color: tuple[int, int, int], size: tuple[int, int] = (64, 64)) -> None:
    Image.new("RGB", size, color=color).save(path)


def test_standard_package_roundtrip(tmp_path: Path) -> None:
    receiver_private, receiver_public = _save_key_pair(tmp_path)
    image_path = tmp_path / "secret.png"
    package_path = tmp_path / "secret.ssimg"
    _create_sample_image(image_path, (30, 90, 150))

    package = save_secure_package(str(image_path), receiver_public, str(package_path))
    plaintext, parsed_package, restored_hash = decrypt_secure_package(read_bytes(str(package_path)), receiver_private)

    assert package.payload_kind == "image"
    assert package.original_name == "secret.png"
    assert parsed_package.original_sha256 == restored_hash
    assert plaintext == image_path.read_bytes()


def test_tampered_package_fails(tmp_path: Path) -> None:
    receiver_private, receiver_public = _save_key_pair(tmp_path)
    image_path = tmp_path / "secret.png"
    package_path = tmp_path / "secret.ssimg"
    _create_sample_image(image_path, (100, 40, 20))

    save_secure_package(str(image_path), receiver_public, str(package_path))
    tampered = bytearray(read_bytes(str(package_path)))
    tampered[-10] ^= 1

    try:
        decrypt_secure_package(bytes(tampered), receiver_private)
    except Exception:
        assert True
    else:
        raise AssertionError("Tampered package should fail decryption.")


def test_covert_roundtrip(tmp_path: Path) -> None:
    receiver_private, receiver_public = _save_key_pair(tmp_path)
    secret_path = tmp_path / "secret.png"
    cover_path = tmp_path / "cover.png"
    stego_path = tmp_path / "stego.png"
    _create_sample_image(secret_path, (10, 160, 60), size=(64, 64))
    _create_sample_image(cover_path, (200, 200, 200), size=(300, 300))

    hide_package_in_cover(str(secret_path), receiver_public, str(cover_path), str(stego_path))
    package_bytes = extract_payload_from_png(str(stego_path))
    plaintext, _, _ = decrypt_secure_package(package_bytes, receiver_private)

    assert plaintext == secret_path.read_bytes()


def test_covert_message_roundtrip(tmp_path: Path) -> None:
    receiver_private, receiver_public = _save_key_pair(tmp_path)
    cover_path = tmp_path / "cover.png"
    stego_path = tmp_path / "message_stego.png"
    secret_message = "Meet at 8 PM. Bring the blue folder."
    _create_sample_image(cover_path, (180, 180, 180), size=(256, 256))

    package = hide_message_in_cover(secret_message, receiver_public, str(cover_path), str(stego_path))
    plaintext, parsed_package, restored_hash = extract_and_decrypt_payload(str(stego_path), receiver_private)

    assert package.payload_kind == "message"
    assert parsed_package.payload_kind == "message"
    assert plaintext.decode("utf-8") == secret_message
    assert restored_hash == parsed_package.original_sha256


def test_wrong_private_key_fails(tmp_path: Path) -> None:
    receiver_private, receiver_public = _save_key_pair(tmp_path)
    wrong_private, _ = _save_key_pair(tmp_path / "other")
    image_path = tmp_path / "secret.png"
    package_path = tmp_path / "secret.ssimg"
    _create_sample_image(image_path, (80, 90, 100))

    save_secure_package(str(image_path), receiver_public, str(package_path))

    with pytest.raises(ValueError, match="selected private key does not match"):
        decrypt_secure_package(read_bytes(str(package_path)), wrong_private)


def test_unsupported_secret_file_type_fails(tmp_path: Path) -> None:
    _, receiver_public = _save_key_pair(tmp_path)
    text_path = tmp_path / "secret.txt"
    package_path = tmp_path / "secret.ssimg"
    text_path.write_text("not an image", encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported file type"):
        save_secure_package(str(text_path), receiver_public, str(package_path))


def test_invalid_cover_image_type_fails(tmp_path: Path) -> None:
    _, receiver_public = _save_key_pair(tmp_path)
    secret_path = tmp_path / "secret.png"
    cover_path = tmp_path / "cover.jpg"
    stego_path = tmp_path / "stego.png"
    _create_sample_image(secret_path, (1, 2, 3))
    _create_sample_image(cover_path, (8, 9, 10))

    with pytest.raises(ValueError, match="Unsupported file type"):
        hide_package_in_cover(str(secret_path), receiver_public, str(cover_path), str(stego_path))


def test_insufficient_cover_capacity_fails(tmp_path: Path) -> None:
    _, receiver_public = _save_key_pair(tmp_path)
    secret_path = tmp_path / "secret.png"
    cover_path = tmp_path / "cover.png"
    stego_path = tmp_path / "stego.png"
    _create_sample_image(secret_path, (10, 20, 30), size=(128, 128))
    _create_sample_image(cover_path, (200, 200, 200), size=(10, 10))

    with pytest.raises(ValueError, match="too small"):
        hide_package_in_cover(str(secret_path), receiver_public, str(cover_path), str(stego_path))


def test_corrupted_stego_payload_fails(tmp_path: Path) -> None:
    image_path = tmp_path / "plain.png"
    _create_sample_image(image_path, (44, 55, 66), size=(64, 64))

    with pytest.raises(ValueError, match="No SecureSend payload"):
        extract_payload_from_png(str(image_path))


def test_restored_image_output_must_be_supported_extension(tmp_path: Path) -> None:
    receiver_private, receiver_public = _save_key_pair(tmp_path)
    image_path = tmp_path / "secret.png"
    package_path = tmp_path / "secret.ssimg"
    output_path = tmp_path / "restored.txt"
    _create_sample_image(image_path, (77, 88, 99))

    save_secure_package(str(image_path), receiver_public, str(package_path))

    with pytest.raises(ValueError, match="Restored image output"):
        restore_package_to_image(str(package_path), receiver_private, str(output_path))


def test_package_output_must_use_ssimg_extension(tmp_path: Path) -> None:
    _, receiver_public = _save_key_pair(tmp_path)
    image_path = tmp_path / "secret.png"
    package_path = tmp_path / "secret.json"
    _create_sample_image(image_path, (12, 34, 56))

    with pytest.raises(ValueError, match=r"\.ssimg"):
        save_secure_package(str(image_path), receiver_public, str(package_path))
