# S-AES CBC Cryptography Project

An educational Python implementation of **Simplified AES (S-AES)** with **CBC mode**, including a brute-force key recovery demo.

## Overview

This project demonstrates:
- S-AES block encryption/decryption (16-bit block, 16-bit key)
- CBC (Cipher Block Chaining) mode of operation
- PKCS#7 padding for 2-byte blocks
- Finite-field arithmetic over GF(2^4)
- Brute-force cryptanalysis across the full 16-bit keyspace

This codebase is built for learning and experimentation, not production security.

## Project Structure

- `saes_cipher.py` - Core S-AES primitives and block encrypt/decrypt
- `saes_mode.py` - CBC mode + padding/unpadding helpers
- `saes_gf.py` - GF(2^4) multiplication and inverse operations
- `saes_cryptanalysis.py` - Brute-force key recovery demo
- `saes_test.py` - End-to-end self-test suite and demonstrations

## Requirements

- Python 3.8+
- No third-party dependencies (standard library only)

## Quick Start

Run the full test/demo suite:

```bash
python saes_test.py
```

Expected output includes:
- Key schedule and encryption trace
- Cipher/decrypt roundtrip checks
- CBC mode test
- Brute-force attack timing and recovered key

## How It Works

### 1) Block Cipher (`saes_cipher.py`)

Implements two-round S-AES using:
- SubNibbles / inverse SubNibbles
- ShiftRows
- MixColumns / inverse MixColumns
- AddRoundKey
- Key expansion from one 16-bit key into 3 round keys

### 2) CBC Mode (`saes_mode.py`)

For each plaintext block `P_i`:
- `X_i = P_i XOR C_(i-1)` (or IV for first block)
- `C_i = E_K(X_i)`

Decryption reverses this flow and removes PKCS#7 padding.

### 3) Cryptanalysis (`saes_cryptanalysis.py`)

Performs exhaustive search over all keys:
- Tries keys from `0x0000` to `0xFFFF`
- Decrypts ciphertext under each candidate key
- Returns when known plaintext matches

## Security Note

S-AES is intentionally small and insecure for real-world use.  
It is useful for understanding block cipher structure, modes of operation, and attack concepts.

## Example Parameters Used in Demos

- Key: `0x4AF5`
- IV: `0x1234`
- Example message: `b"CRYPTOGRAPHY"`
