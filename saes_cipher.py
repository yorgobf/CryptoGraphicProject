from saes_gf import gf_mul, gf_inv

# S-BOX
# 

SBOX = [0x9, 0x4, 0xA, 0xB, 0xD, 0x1, 0x8, 0x5,
        0x6, 0x2, 0x0, 0x3, 0xC, 0xE, 0xF, 0x7]

INV_SBOX = [0] * 16
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i


# State helpers

def _to_matrix(word: int) -> list:
    return [
        [(word >> 12) & 0xF, (word >> 8) & 0xF],
        [(word >> 4) & 0xF, (word >> 0) & 0xF],
    ]


def _from_matrix(m: list) -> int:
    return (m[0][0] << 12) | (m[0][1] << 8) | (m[1][0] << 4) | m[1][1]


# Key expansion

_RCON = [0x80, 0x30]


def key_expansion(key: int) -> list:
    def rot_nib(w: int) -> int:
        return ((w & 0xF) << 4) | ((w >> 4) & 0xF)

    def sub_nib(w: int) -> int:
        return (SBOX[(w >> 4) & 0xF] << 4) | SBOX[w & 0xF]

    w = [0] * 6
    w[0] = (key >> 8) & 0xFF
    w[1] = key & 0xFF

    w[2] = w[0] ^ _RCON[0] ^ sub_nib(rot_nib(w[1]))
    w[3] = w[2] ^ w[1]

    w[4] = w[2] ^ _RCON[1] ^ sub_nib(rot_nib(w[3]))
    w[5] = w[4] ^ w[3]

    return [
        (w[0] << 8) | w[1],
        (w[2] << 8) | w[3],
        (w[4] << 8) | w[5],
    ]


# Transformations

def sub_nibbles(state: int, inverse: bool = False) -> int:
    box = INV_SBOX if inverse else SBOX
    m = _to_matrix(state)
    for r in range(2):
        for c in range(2):
            m[r][c] = box[m[r][c]]
    return _from_matrix(m)


def shift_rows(state: int) -> int:
    m = _to_matrix(state)
    m[1][0], m[1][1] = m[1][1], m[1][0]
    return _from_matrix(m)


inv_shift_rows = shift_rows


_MC_FWD = [[1, 4], [4, 1]]
_MC_INV = [[9, 2], [2, 9]]


def mix_columns(state: int, inverse: bool = False) -> int:
    mat = _MC_INV if inverse else _MC_FWD
    m = _to_matrix(state)

    for c in range(2):
        s0, s1 = m[0][c], m[1][c]
        m[0][c] = gf_mul(mat[0][0], s0) ^ gf_mul(mat[0][1], s1)
        m[1][c] = gf_mul(mat[1][0], s0) ^ gf_mul(mat[1][1], s1)

    return _from_matrix(m)


def add_round_key(state: int, key: int) -> int:
    return state ^ key


# Encryption / Decryption

def encrypt_block(pt: int, key: int) -> int:
    K = key_expansion(key)
    state = pt

    state = add_round_key(state, K[0])

    state = sub_nibbles(state)
    state = shift_rows(state)
    state = mix_columns(state)
    state = add_round_key(state, K[1])

    state = sub_nibbles(state)
    state = shift_rows(state)
    state = add_round_key(state, K[2])

    return state


def decrypt_block(ct: int, key: int) -> int:
    K = key_expansion(key)
    state = ct

    state = add_round_key(state, K[2])
    state = shift_rows(state)
    state = sub_nibbles(state, inverse=True)

    state = add_round_key(state, K[1])
    state = mix_columns(state, inverse=True)
    state = shift_rows(state)
    state = sub_nibbles(state, inverse=True)

    state = add_round_key(state, K[0])

    return state