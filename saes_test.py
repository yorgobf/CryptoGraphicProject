from saes_cipher import *
from saes_cryptanalysis import brute_force_cbc
from saes_gf import gf_mul, gf_inv
from saes_mode import *
import random
import time

if __name__ == "__main__":

    SEP = "-" * 56

    print(SEP)
    print("  S-AES  |  Self-Test Suite")
    print(SEP)

    demo_key = 0x4AF5
    K = key_expansion(demo_key)

    print(f"\nKey Schedule  (key = {demo_key:#06x})")
    for i, k in enumerate(K):
        print(f"  K{i} = {k:#06x}  ({k:016b})")

    expected_ks = [0x4AF5, 0xDD28, 0x87AF]
    print(f"  Key schedule matches Stallings: {K == expected_ks}")

    demo_pt = 0xD728
    print(f"\nEncryption Trace  (pt = {demo_pt:#06x}, key = {demo_key:#06x})")

    state = demo_pt
    state = add_round_key(state, K[0])
    print(f"  after AddRoundKey(K0) : {state:#06x}")

    state = sub_nibbles(state)
    print(f"  after SubNibbles      : {state:#06x}")

    state = shift_rows(state)
    print(f"  after ShiftRows       : {state:#06x}")

    state = mix_columns(state)
    print(f"  after MixColumns      : {state:#06x}")

    state = add_round_key(state, K[1])
    print(f"  after AddRoundKey(K1) : {state:#06x}")

    state = sub_nibbles(state)
    print(f"  after SubNibbles      : {state:#06x}")

    state = shift_rows(state)
    print(f"  after ShiftRows       : {state:#06x}")

    state = add_round_key(state, K[2])
    print(f"  ciphertext            : {state:#06x}")

    demo_ct = state

    recovered = decrypt_block(demo_ct, demo_key)
    print(f"\nDecryption  {demo_ct:#06x}  ->  {recovered:#06x}")
    print(f"  Roundtrip OK : {recovered == demo_pt}")

    gf_ok = all(gf_mul(a, gf_inv(a)) == 1 for a in range(1, 16))
    sbox_ok = all(SBOX[INV_SBOX[v]] == v for v in range(16))

    print(f"\nGF(2^4) inverses correct      : {'PASS' if gf_ok else 'FAIL'}")
    print(f"SBOX / INV_SBOX consistent    : {'PASS' if sbox_ok else 'FAIL'}")

    N = 10_000
    all_ok = all(
        decrypt_block(encrypt_block(p, k), k) == p
        for p, k in (
            (random.randint(0, 0xFFFF), random.randint(0, 0xFFFF))
            for _ in range(N)
        )
    )

    print(f"Roundtrip smoke test ({N:,} pairs): {'PASS' if all_ok else 'FAIL'}")
    print(SEP)

    # CBC MODE TEST

    print("\n" + SEP)
    print("  CBC MODE TEST")
    print(SEP)

    key = 0x4AF5
    iv = 0x1234
    message = b"CRYPTOGRAPHY"

    print("Original message:", message)

    ct = cbc_encrypt(message, key, iv)
    print("Cipher blocks:", [hex(x) for x in ct])

    recovered = cbc_decrypt(ct, key, iv)
    print("Decrypted message:", recovered)

    print("CBC Roundtrip OK:", recovered == message)

    # BRUTE FORCE TEST

    print("\n" + SEP)
    print("  BRUTE FORCE ATTACK")
    print(SEP)

    start = time.time()
    found_key = brute_force_cbc(ct, message, iv)
    end = time.time()

    print("Recovered key:", hex(found_key) if found_key else None)
    print("Time taken:", end - start)