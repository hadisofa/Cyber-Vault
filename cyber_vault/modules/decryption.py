import struct
from typing import Tuple

from modules.block_cipher import (
    decrypt_nibbles,
    derive_key,
    nibbles_to_bytes,
)
from modules.crypto_utils import (
    InvalidEncryptedFileError,
    unpack_container,
)


def decrypt_file(container: bytes, key: str, credential_type: str = "key") -> Tuple[bytes, str]:
    """Decrypt a 4-bit ECB, CBC, or CTR Cyber Vault container."""
    del credential_type
    key = derive_key(key)
    metadata, ciphertext = unpack_container(container)

    if metadata["version"] != 3:
        raise InvalidEncryptedFileError(
            "File lama menggunakan format yang tidak didukung oleh versi metode materi ini."
        )

    if len(ciphertext) * 2 != metadata["cipher_nibble_count"]:
        raise InvalidEncryptedFileError("Ukuran ciphertext tidak sesuai dengan metadata.")

    cipher_nibbles = []
    for value in ciphertext:
        cipher_nibbles.append(format(value >> 4, "04b"))
        cipher_nibbles.append(format(value & 0x0F, "04b"))

    plain_nibbles = decrypt_nibbles(cipher_nibbles, key, metadata["mode"])
    try:
        payload = nibbles_to_bytes(plain_nibbles)
    except ValueError as error:
        raise InvalidEncryptedFileError("Kunci salah atau data file rusak.") from error

    if len(payload) < 2:
        raise InvalidEncryptedFileError("Kunci salah atau isi file tidak lengkap.")
    filename_size = struct.unpack(">H", payload[:2])[0]
    filename_end = 2 + filename_size
    if filename_size == 0 or filename_end > len(payload):
        raise InvalidEncryptedFileError("Kunci salah atau nama file rusak.")

    try:
        filename = payload[2:filename_end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise InvalidEncryptedFileError("Kunci salah atau nama file rusak.") from error

    plaintext = payload[filename_end:]
    if len(plaintext) != metadata["original_size"]:
        raise InvalidEncryptedFileError("Kunci salah atau ukuran file tidak sesuai.")
    return plaintext, filename