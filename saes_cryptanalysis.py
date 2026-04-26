from saes_mode import cbc_encrypt, cbc_decrypt


def brute_force_cbc(ciphertext, known_plaintext, iv):

    print("[*] Starting CBC brute force attack...")

    trials = 0

    for key in range(0x0000, 0x10000):
        trials += 1

        try:
            pt = cbc_decrypt(ciphertext, key, iv)

            if pt == known_plaintext:
                print(f"\n[+] Key found: {hex(key)}")
                print(f"[+] Total trials: {trials}")
                return key

        except ValueError:
            continue

    print("[-] Key not found")
    print(f"[+] Total trials: {trials}")
    return None


# DEMO

if __name__ == "__main__":

    key = 0x4AF5
    iv = 0x1234
    plaintext = b"HELLO"

    print("Original plaintext:", plaintext)

    ciphertext = cbc_encrypt(plaintext, key, iv)
    print("Ciphertext blocks:", [hex(x) for x in ciphertext])

    brute_force_cbc(ciphertext, plaintext, iv)