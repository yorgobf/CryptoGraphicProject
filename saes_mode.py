"""
S-AES Modes of Operation (CBC)
================================
Implements CBC mode on top of S-AES block cipher.

Block size: 16 bits (2 bytes)
"""

from saes_cipher import encrypt_block, decrypt_block

# Helpers

def xor16(a: int, b: int) -> int:
    return a ^ b


# PKCS#7 Padding (for 16-bit blocks)

BLOCK_SIZE = 2  # bytes


def pad_pkcs7(data: bytes) -> bytes:
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)


def unpad_pkcs7(data: bytes) -> bytes:
    pad_len = data[-1]

    # ✅ validation (important!)
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid padding")

    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding")

    return data[:-pad_len]


# Conversion helpers

def bytes_to_blocks(data: bytes) -> list:
    return [
        (data[i] << 8) | data[i + 1]
        for i in range(0, len(data), 2)
    ]


def blocks_to_bytes(blocks: list) -> bytes:
    result = bytearray()
    for b in blocks:
        result.append((b >> 8) & 0xFF)
        result.append(b & 0xFF)
    return bytes(result)


# CBC ENCRYPTION

def cbc_encrypt(plaintext: bytes, key: int, iv: int) -> list:
    plaintext = pad_pkcs7(plaintext)
    blocks = bytes_to_blocks(plaintext)

    ciphertext = []
    prev = iv

    for p in blocks:
        x = xor16(p, prev)
        c = encrypt_block(x, key)
        ciphertext.append(c)
        prev = c

    return ciphertext


# CBC DECRYPTION

def cbc_decrypt(ciphertext: list, key: int, iv: int) -> bytes:
    plaintext_blocks = []
    prev = iv

    for c in ciphertext:
        p = decrypt_block(c, key)
        p = xor16(p, prev)
        plaintext_blocks.append(p)
        prev = c

    raw = blocks_to_bytes(plaintext_blocks)
    return unpad_pkcs7(raw)


# DEMO

if __name__ == "__main__":
    key = 0x4AF5
    iv = 0x1234

    message = b"HELLO WORLD"

    print("Original:", message)

    ct = cbc_encrypt(message, key, iv)
    print("Cipher blocks:", [hex(x) for x in ct])

    pt = cbc_decrypt(ct, key, iv)
    print("Decrypted:", pt)