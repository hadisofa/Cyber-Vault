import hashlib


def validate_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError("Kunci harus berupa 4-bit biner.")
    key = key.strip()
    if len(key) != 4 or any(bit not in "01" for bit in key):
        raise ValueError("Kunci harus tepat 4 bit, misalnya 1011.")
    return key


def derive_key(password: str) -> str:
    """Turn any text password into the 4-bit key used by the block cipher.

    A password that is already exactly four binary characters (for example
    ``1011``) is used as-is, so keys from the course material and files made
    with the old binary-only version keep working. Any other text is hashed
    with SHA-256 and the first 4 bits of the digest become the key.
    """
    if not isinstance(password, str):
        raise ValueError("Kunci harus berupa teks.")
    password = password.strip()
    if not password:
        raise ValueError("Kunci tidak boleh kosong.")
    if len(password) == 4 and all(bit in "01" for bit in password):
        return password
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return format(digest[0] >> 4, "04b")


def xor_4(left: str, right: str) -> str:
    if len(left) != 4 or len(right) != 4:
        raise ValueError("Operasi XOR membutuhkan blok 4-bit.")
    return "".join("1" if a != b else "0" for a, b in zip(left, right))


def rotate_left_1(block: str) -> str:
    if len(block) != 4:
        raise ValueError("Rotasi membutuhkan blok 4-bit.")
    return block[1:] + block[0]


def rotate_right_1(block: str) -> str:
    if len(block) != 4:
        raise ValueError("Rotasi membutuhkan blok 4-bit.")
    return block[-1] + block[:-1]


def encrypt_block(block: str, key: str) -> str:
    return rotate_left_1(xor_4(block, key))


def decrypt_block(block: str, key: str) -> str:
    return xor_4(rotate_right_1(block), key)


def bytes_to_nibbles(data: bytes) -> list[str]:
    nibbles = []
    for value in data:
        nibbles.append(format(value >> 4, "04b"))
        nibbles.append(format(value & 0x0F, "04b"))
    return nibbles


def nibbles_to_bytes(nibbles: list[str]) -> bytes:
    if len(nibbles) % 2 != 0:
        raise ValueError("Jumlah blok 4-bit tidak genap.")
    output = bytearray()
    for index in range(0, len(nibbles), 2):
        high = int(nibbles[index], 2)
        low = int(nibbles[index + 1], 2)
        output.append((high << 4) | low)
    return bytes(output)


def encrypt_nibbles(nibbles: list[str], key: str, mode: str) -> list[str]:
    key = validate_key(key)
    mode = mode.upper()
    if mode not in {"ECB", "CBC", "CTR"}:
        raise ValueError("Mode harus ECB, CBC, atau CTR.")

    ciphertext = []
    if mode == "ECB":
        return [encrypt_block(block, key) for block in nibbles]

    if mode == "CBC":
        previous = "0000"
        for block in nibbles:
            cipher_block = encrypt_block(xor_4(block, previous), key)
            ciphertext.append(cipher_block)
            previous = cipher_block
        return ciphertext

    counter = 1
    for block in nibbles:
        counter_block = format(counter & 0x0F, "04b")
        keystream = encrypt_block(counter_block, key)
        ciphertext.append(xor_4(block, keystream))
        counter = (counter + 1) & 0x0F
    return ciphertext


def decrypt_nibbles(nibbles: list[str], key: str, mode: str) -> list[str]:
    key = validate_key(key)
    mode = mode.upper()
    if mode not in {"ECB", "CBC", "CTR"}:
        raise ValueError("Mode harus ECB, CBC, atau CTR.")

    plaintext = []
    if mode == "ECB":
        return [decrypt_block(block, key) for block in nibbles]

    if mode == "CBC":
        previous = "0000"
        for cipher_block in nibbles:
            plain_block = xor_4(decrypt_block(cipher_block, key), previous)
            plaintext.append(plain_block)
            previous = cipher_block
        return plaintext

    counter = 1
    for cipher_block in nibbles:
        counter_block = format(counter & 0x0F, "04b")
        keystream = encrypt_block(counter_block, key)
        plaintext.append(xor_4(cipher_block, keystream))
        counter = (counter + 1) & 0x0F
    return plaintext