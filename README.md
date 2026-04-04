# SecureSend

SecureSend is an experimental desktop application for secure image transfer and covert communication. It demonstrates modern cryptography for encrypted image exchange and optional steganography for hiding encrypted content inside PNG images.

This project is intended for experimental and educational use only. It is not production-ready security software.

## Project Overview

SecureSend provides two main workflows:

- Standard secure transfer for encrypting and restoring supported image files
- Covert mode for hiding an encrypted image or encrypted text message inside a PNG cover image

The application uses public-key agreement to derive a shared secret, encrypts payloads with authenticated encryption, and verifies file recovery with SHA-256 hashing.

## Key Features

- Standard encrypted image transfer using `X25519`, `HKDF-SHA256`, and `AES-256-GCM`
- Covert mode that embeds an encrypted image or encrypted UTF-8 message inside a `PNG`
- Shared key manager for generating, loading, and selecting key pairs
- Separate key selection for encryption and decryption to reduce wrong-key mistakes
- Receiver public-key fingerprint checking and trusted-key workflow
- Tamper detection during decryption and extraction
- SHA-256 verification to confirm restored content matches the original

## Supported Formats

- Secret images: `PNG`, `JPG`, `JPEG`, `BMP`, `GIF`, `WEBP`
- Cover images for covert mode: `PNG` only
- Standard encrypted output: `*.ssimg`
- Hidden message payloads: UTF-8 text entered in the app

## Limitations

- Standard mode supports image files only, not arbitrary documents or generic file types
- Covert mode supports `PNG` cover images only
- Editing, resizing, or recompressing a stego image may destroy the hidden payload
- Large payloads require sufficiently large cover images
- Encrypted packages still expose some metadata, including the original filename and MIME type
- Sender authentication is not provided (no digital signatures); ephemeral sender keys are used per package
- HKDF currently uses no salt currently 
- Package metadata (original filename and MIME type) is not authenticated by AEAD

## Run From Source

```powershell
Set-Location 'F:\Projects\SecureSend'
py -m pip install -r requirements.txt
py app.py
```

## Test

```powershell
Set-Location 'F:\Projects\SecureSend'
py -m pytest
```
