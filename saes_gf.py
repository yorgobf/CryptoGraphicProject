_POLY = 0b10011  # x^4 + x + 1


def gf_mul(a: int, b: int) -> int:
    result = 0
    for _ in range(4):
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & 0x10:
            a ^= _POLY
    return result & 0xF


def gf_inv(a: int) -> int:
    if a == 0:
        return 0
    for x in range(1, 16):
        if gf_mul(a, x) == 1:
            return x
    raise ArithmeticError(f"No inverse found for {a:#x}")