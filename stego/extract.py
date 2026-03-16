from pathlib import Path

from PIL import Image

from stego.embed import STEGO_MAGIC


def _bits_to_bytes(bits: list[int]) -> bytes:
    data = bytearray()
    for start in range(0, len(bits), 8):
        byte = 0
        for bit in bits[start:start + 8]:
            byte = (byte << 1) | bit
        data.append(byte)
    return bytes(data)


def extract_payload_from_png(stego_image_path: str) -> bytes:
    if Path(stego_image_path).suffix.lower() != ".png":
        raise ValueError("Covert mode extraction only supports PNG files.")

    image = Image.open(stego_image_path).convert("RGB")
    pixel_map = image.load()
    bits: list[int] = []
    for y_coord in range(image.height):
        for x_coord in range(image.width):
            red, green, blue = pixel_map[x_coord, y_coord]
            bits.extend([red & 1, green & 1, blue & 1])

    header_bit_count = (len(STEGO_MAGIC) + 4) * 8
    header = _bits_to_bytes(bits[:header_bit_count])
    magic = header[:len(STEGO_MAGIC)]
    if magic != STEGO_MAGIC:
        raise ValueError("No SecureSend payload was found in the selected image.")

    payload_length = int.from_bytes(header[len(STEGO_MAGIC):len(STEGO_MAGIC) + 4], "big")
    payload_bit_count = payload_length * 8
    payload_start = header_bit_count
    payload_end = payload_start + payload_bit_count
    if payload_end > len(bits):
        raise ValueError("The embedded payload is incomplete or corrupted.")

    return _bits_to_bytes(bits[payload_start:payload_end])
