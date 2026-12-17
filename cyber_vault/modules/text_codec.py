"""Convert Cyber Vault containers to and from plain-text representations.

The block cipher itself is unchanged: these helpers only change how the same
ciphertext bytes are written down (Base64, hex, or 4-bit blocks).
"""

import base64
import binascii
import re

from modules.block_cipher import bytes_to_nibbles
from modules.crypto_utils import MAGIC_V3, unpack_container


# Containers larger than this are not rendered as text in the UI.
MAX_TEXT_OUTPUT_BYTES = 200_000

_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]+$")


def _wrap(text: str, line_length: int) -> str:
    return "\n".join(
        text[index : index + line_length] for index in range(0, len(text), line_length)
    )


def container_to_base64(container: bytes, line_length: int = 76) -> str:
    """Whole .enc container as wrapped Base64 text."""
    return _wrap(base64.b64encode(container).decode("ascii"), line_length)


def container_to_hex(container: bytes, line_length: int = 64) -> str:
    """Whole .enc container as wrapped hexadecimal text."""
    return _wrap(container.hex(), line_length)


def ciphertext_to_blocks(
    container: bytes,
    max_blocks: int = 2000,
    blocks_per_line: int = 8,
) -> str:
    """Ciphertext only, written as 4-bit blocks (display only, no header)."""
    _, ciphertext = unpack_container(container)
    blocks = bytes_to_nibbles(ciphertext)
    shown = blocks[:max_blocks]
    lines = [
        " ".join(shown[index : index + blocks_per_line])
        for index in range(0, len(shown), blocks_per_line)
    ]
    if len(blocks) > max_blocks:
        lines.append(f"... ({len(blocks) - max_blocks} blok lagi tidak ditampilkan)")
    return "\n".join(lines)


def text_to_container(text: str) -> bytes:
    """Read a pasted Base64 or hex string back into the original container."""
    if not isinstance(text, str):
        raise ValueError("Teks terenkripsi harus berupa teks.")
    compact = "".join(text.split())
    if not compact:
        raise ValueError("Tempel teks terenkripsi (Base64 atau hex) terlebih dahulu.")

    decoders = []
    if len(compact) % 2 == 0 and _HEX_PATTERN.match(compact):
        decoders.append(lambda: bytes.fromhex(compact))
    padded = compact + "=" * (-len(compact) % 4)
    decoders.append(lambda: base64.b64decode(padded, validate=True))

    for decode in decoders:
        try:
            data = decode()
        except (ValueError, binascii.Error):
            continue
        if data.startswith(MAGIC_V3):
            return data
    raise ValueError(
        "Teks tidak dikenali. Tempel teks Base64 atau hex hasil enkripsi "
        "Cyber Vault secara utuh."
    )