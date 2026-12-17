import json
import struct
from pathlib import PurePosixPath
from typing import Any, Dict, Tuple


MAGIC_V3 = b"CVLTBLK1"
MAGIC = MAGIC_V3
FORMAT_NAME = "cyber-vault"
FORMAT_VERSION = 3
MAX_HEADER_SIZE = 16 * 1024
V3_HEADER_FIELDS = {
    "format",
    "version",
    "mode",
    "filename",
    "original_size",
    "cipher_nibble_count",
}


class InvalidEncryptedFileError(ValueError):
    """Raised when a block-cipher container is invalid or unsupported."""


def canonical_json(data: Dict[str, Any]) -> bytes:
    return json.dumps(
        data,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def safe_filename(filename: str) -> str:
    normalized = filename.replace("\\", "/")
    name = PurePosixPath(normalized).name
    name = "".join(
        character
        for character in name
        if character >= " " and character not in '<>:"|?*'
    ).strip(" .")
    if not name or name in {".", ".."}:
        return "recovered_file"
    return name[:240]


def pack_container(metadata: Dict[str, Any], ciphertext: bytes) -> bytes:
    header = canonical_json(metadata)
    if len(header) > MAX_HEADER_SIZE:
        raise ValueError("Metadata file terlalu besar.")
    return MAGIC_V3 + struct.pack(">I", len(header)) + header + ciphertext


def unpack_container(container: bytes) -> Tuple[Dict[str, Any], bytes]:
    if not isinstance(container, bytes) or len(container) < len(MAGIC_V3) + 4:
        raise InvalidEncryptedFileError("File tidak memiliki format Cyber Vault.")
    magic = container[: len(MAGIC_V3)]
    if magic != MAGIC_V3:
        raise InvalidEncryptedFileError(
            "Format file tidak dikenali. Pilih file .enc dari Cyber Vault."
        )

    header_size = struct.unpack(">I", container[len(magic) : len(magic) + 4])[0]
    header_start = len(magic) + 4
    ciphertext_start = header_start + header_size
    if header_size == 0 or header_size > MAX_HEADER_SIZE:
        raise InvalidEncryptedFileError("Ukuran metadata file tidak valid.")
    if ciphertext_start > len(container):
        raise InvalidEncryptedFileError("Metadata file terenkripsi terpotong.")

    try:
        metadata = json.loads(container[header_start:ciphertext_start].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidEncryptedFileError("Metadata file rusak.") from error

    if not isinstance(metadata, dict):
        raise InvalidEncryptedFileError("Metadata file rusak.")
    if set(metadata) != V3_HEADER_FIELDS:
        raise InvalidEncryptedFileError("Struktur metadata file tidak valid.")
    if (
        metadata["format"] != FORMAT_NAME
        or isinstance(metadata["version"], bool)
        or metadata["version"] != FORMAT_VERSION
    ):
        raise InvalidEncryptedFileError("Versi format file tidak didukung.")
    if metadata["mode"] not in {"ECB", "CBC", "CTR"}:
        raise InvalidEncryptedFileError("Mode block cipher tidak didukung.")
    if not isinstance(metadata["filename"], str) or not metadata["filename"]:
        raise InvalidEncryptedFileError("Nama file di metadata tidak valid.")
    if (
        isinstance(metadata["original_size"], bool)
        or not isinstance(metadata["original_size"], int)
        or metadata["original_size"] < 0
    ):
        raise InvalidEncryptedFileError("Ukuran file asli tidak valid.")
    if (
        isinstance(metadata["cipher_nibble_count"], bool)
        or not isinstance(metadata["cipher_nibble_count"], int)
        or metadata["cipher_nibble_count"] < 0
        or metadata["cipher_nibble_count"] % 2 != 0
    ):
        raise InvalidEncryptedFileError("Jumlah blok 4-bit tidak valid.")

    ciphertext = container[ciphertext_start:]
    if len(ciphertext) * 2 != metadata["cipher_nibble_count"]:
        raise InvalidEncryptedFileError("Ukuran ciphertext tidak sesuai metadata.")
    return metadata, ciphertext
