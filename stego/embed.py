from pathlib import Path

from PIL import Image

STEGO_MAGIC = b"SSSTEG1"


def _bytes_to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def calculate_capacity_bytes(image_path: str) -> int:
    image = Image.open(image_path).convert("RGB")
    return (image.width * image.height * 3) // 8


def embed_payload_in_png(cover_image_path: str, payload: bytes, output_path: str) -> None:
    if Path(cover_image_path).suffix.lower() != ".png":
        raise ValueError("Covert mode only supports PNG cover images.")

    image = Image.open(cover_image_path).convert("RGB")
    pixel_map = image.load()

    framed_payload = STEGO_MAGIC + len(payload).to_bytes(4, "big") + payload
    payload_bits = _bytes_to_bits(framed_payload)
    capacity_bits = image.width * image.height * 3

    if len(payload_bits) > capacity_bits:
        raise ValueError("Cover image is too small for the encrypted payload.")

    bit_index = 0
    for y_coord in range(image.height):
        for x_coord in range(image.width):
            red, green, blue = pixel_map[x_coord, y_coord]
            channels = [red, green, blue]
            for index in range(3):
                if bit_index >= len(payload_bits):
                    break
                channels[index] = (channels[index] & 0xFE) | payload_bits[bit_index]
                bit_index += 1
            pixel_map[x_coord, y_coord] = tuple(channels)
            if bit_index >= len(payload_bits):
                image.save(output_path, format="PNG")
                return

    image.save(output_path, format="PNG")
