import struct
from typing import Tuple

from modules.block_cipher import (
    bytes_to_nibbles,
    derive_key,
    encrypt_nibbles,
)
from modules.crypto_utils import (
    FORMAT_NAME,
    FORMAT_VERSION,
    pack_container,
    safe_filename,
)


def encrypt_file(file_data: bytes, filename: str, key: str, mode: str = "ECB") -> Tuple[bytes, str]:
    """Encrypt a file with the 4-bit ECB, CBC, or CTR method taught in the material."""
    if not isinstance(file_data, bytes):
        raise TypeError("Isi file harus berupa bytes.")

    key = derive_key(key)
    mode = mode.upper()
    if mode not in {"ECB", "CBC", "CTR"}:
        raise ValueError("Mode harus ECB, CBC, atau CTR.")

    safe_name = safe_filename(filename).encode("utf-8")
    if not safe_name or len(safe_name) > 65535:
        raise ValueError("Nama file tidak valid.")

    payload = struct.pack(">H", len(safe_name)) + safe_name + file_data
    plain_nibbles = bytes_to_nibbles(payload)
    cipher_nibbles = encrypt_nibbles(plain_nibbles, key, mode)

    ciphertext = bytearray()
    for index in range(0, len(cipher_nibbles), 2):
        high = int(cipher_nibbles[index], 2)
        low = int(cipher_nibbles[index + 1], 2)
        ciphertext.append((high << 4) | low)

    metadata = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "mode": mode,
        "filename": safe_filename(filename),
        "original_size": len(file_data),
        "cipher_nibble_count": len(cipher_nibbles),
    }
    return pack_container(metadata, bytes(ciphertext)), mode