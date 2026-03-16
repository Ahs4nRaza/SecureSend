import struct
from dataclasses import dataclass

PACKAGE_MAGIC = b"SSIMG1"


@dataclass(slots=True)
class SecurePackage:
    version: int
    payload_kind: str
    sender_public_key_pem: bytes
    original_name: str
    original_sha256: str
    mime_type: str
    nonce: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        sender_public_key = self.sender_public_key_pem
        payload_kind = self.payload_kind.encode("utf-8")
        original_name = self.original_name.encode("utf-8")
        original_sha256 = self.original_sha256.encode("utf-8")
        mime_type = self.mime_type.encode("utf-8")
        return b"".join(
            [
                PACKAGE_MAGIC,
                struct.pack(">H", self.version),
                struct.pack(">I", len(payload_kind)),
                payload_kind,
                struct.pack(">I", len(sender_public_key)),
                sender_public_key,
                struct.pack(">I", len(original_name)),
                original_name,
                struct.pack(">I", len(original_sha256)),
                original_sha256,
                struct.pack(">I", len(mime_type)),
                mime_type,
                struct.pack(">I", len(self.nonce)),
                self.nonce,
                struct.pack(">I", len(self.ciphertext)),
                self.ciphertext,
            ]
        )

    @classmethod
    def from_bytes(cls, raw_data: bytes) -> "SecurePackage":
        cursor = 0

        def read_exact(size: int) -> bytes:
            nonlocal cursor
            if cursor + size > len(raw_data):
                raise ValueError("Encrypted file is truncated or corrupted.")
            chunk = raw_data[cursor:cursor + size]
            cursor += size
            return chunk

        def read_text() -> str:
            return read_exact(read_length()).decode("utf-8")

        def read_length() -> int:
            return struct.unpack(">I", read_exact(4))[0]

        magic = read_exact(len(PACKAGE_MAGIC))
        if magic != PACKAGE_MAGIC:
            raise ValueError("Invalid SecureSend encrypted file format.")

        version = struct.unpack(">H", read_exact(2))[0]
        payload_kind = read_text()
        sender_public_key_pem = read_exact(read_length())
        original_name = read_text()
        original_sha256 = read_text()
        mime_type = read_text()
        nonce = read_exact(read_length())
        ciphertext = read_exact(read_length())

        if cursor != len(raw_data):
            raise ValueError("Encrypted file has unexpected trailing data.")

        return cls(
            version=version,
            payload_kind=payload_kind,
            sender_public_key_pem=sender_public_key_pem,
            original_name=original_name,
            original_sha256=original_sha256,
            mime_type=mime_type,
            nonce=nonce,
            ciphertext=ciphertext,
        )
