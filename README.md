# crypto-ctf-toolkit

A clean, well-documented Python toolkit implementing the classical and RSA
cryptographic attacks you reach for most often in Capture-The-Flag challenges.
Every attack is a single, readable function whose docstring explains the math,
states exactly when it applies, and gives a runnable example.

> ⚠️ **For education and authorized CTF/security-research use only.** These are
> deliberately weakened-cryptography breakers; do not point them at systems you
> do not own or have permission to test.

## Features

**RSA attacks** (`crypto_ctf_toolkit.rsa`)
- `small_e_attack` — cube/`e`-th root attack when `e` is tiny and `m^e < n`.
- `common_modulus_attack` — same modulus, two coprime exponents, same message.
- `wieners_attack` — recovers a small private exponent `d` via continued fractions.
- `hastad_broadcast_attack` — same message broadcast to `e` recipients.

**Classical ciphers** (`crypto_ctf_toolkit.classical`)
- `caesar_decrypt` / `caesar_brute_force` — shift cipher, all 26 keys scored.
- `vigenere_decrypt` / `vigenere_solve` — known-key decryption, plus Kasiski +
  index-of-coincidence solving for an unknown key/key-length.
- `single_byte_xor_brute_force` / `repeating_key_xor` / `break_repeating_key_xor`
  — single-byte and repeating-key XOR, with automatic key recovery.

**Number-theory utilities** (`crypto_ctf_toolkit.utils`)
- `gcd`, `egcd`, `modinv`, `crt`, `isqrt`, `iroot`, continued-fraction helpers.

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/hrishikesh/crypto-ctf-toolkit.git
cd crypto-ctf-toolkit
pip install -e .
```

This pulls in the runtime dependencies (`sympy`, `pycryptodome`). For the test
suite, also install the dev extra:

```bash
pip install -e ".[dev]"
pytest
```

## Usage

### RSA — small exponent (cube root)

```python
from Crypto.Util.number import bytes_to_long, long_to_bytes
from crypto_ctf_toolkit.rsa import small_e_attack

n, e = 2 ** 1024, 3
c = pow(bytes_to_long(b"flag{cube}"), e, n)
print(long_to_bytes(small_e_attack(c, e, n)))   # b'flag{cube}'
```

### RSA — common modulus

```python
from crypto_ctf_toolkit.rsa import common_modulus_attack

# c1 = m**e1 % n, c2 = m**e2 % n, gcd(e1, e2) == 1
m = common_modulus_attack(c1, c2, e1, e2, n)
```

### RSA — Wiener's attack (small `d`)

```python
from crypto_ctf_toolkit.rsa import wieners_attack

d = wieners_attack(e, n)   # returns the private exponent, or None
```

### RSA — Hastad's broadcast

```python
from crypto_ctf_toolkit.rsa import hastad_broadcast_attack

# cts[i] = m**e % moduli[i], need at least e ciphertexts
m = hastad_broadcast_attack(cts, moduli, e)
```

### Classical — Caesar

```python
from crypto_ctf_toolkit.classical import caesar_brute_force

key, plaintext = caesar_brute_force("WKH IODJ LV KHUH")[0]
# (3, 'THE FLAG IS HERE')
```

### Classical — Vigenere

```python
from crypto_ctf_toolkit.classical import vigenere_decrypt, vigenere_solve

vigenere_decrypt("RIJVS", "KEY")     # 'HELLO'
key, plaintext = vigenere_solve(ciphertext)   # unknown-key auto-solve
```

### Classical — XOR

```python
from crypto_ctf_toolkit.classical import (
    single_byte_xor_brute_force,
    break_repeating_key_xor,
)

key, pt, score = single_byte_xor_brute_force(ciphertext)[0]
key, pt = break_repeating_key_xor(ciphertext)   # unknown repeating key
```

See [`examples/picoctf_examples.md`](examples/picoctf_examples.md) for four
full, picoCTF-style worked challenges.

## When to use which attack

| Situation you observe                                              | Attack                       | Function                    |
|--------------------------------------------------------------------|------------------------------|-----------------------------|
| `e` is small (3, 5, 7…), one ciphertext, short/unpadded message    | Small-exponent (`e`-th root) | `small_e_attack`            |
| Same message to ≥ `e` recipients, same small `e`, distinct moduli  | Hastad broadcast             | `hastad_broadcast_attack`   |
| One modulus `n`, two ciphertexts, coprime exponents `e1, e2`       | Common modulus               | `common_modulus_attack`     |
| `e` is large/close to `n` (hints at a small private `d`)           | Wiener's attack              | `wieners_attack`            |
| Monoalphabetic shift / ROT-n text                                  | Caesar brute force           | `caesar_brute_force`        |
| Repeating-key alphabetic cipher                                    | Vigenere (Kasiski + IoC)     | `vigenere_solve`            |
| Bytes XORed with a single byte                                     | Single-byte XOR brute force  | `single_byte_xor_brute_force` |
| Bytes XORed with a short repeating key                             | Repeating-key XOR break      | `break_repeating_key_xor`   |

## Project layout

```
crypto_ctf_toolkit/
  rsa/        small_e, common_modulus, wieners, hastad
  classical/  caesar, vigenere, xor
  utils/      number_theory (gcd, modinv, crt, isqrt, iroot, CF helpers)
tests/        test_rsa.py, test_classical.py
examples/     picoctf_examples.md
```

## Cryptography references

- D. Boneh, *Twenty Years of Attacks on the RSA Cryptosystem*, Notices of the
  AMS, 1999 — survey covering small-`e`, common-modulus, Hastad, and Wiener.
- M. Wiener, *Cryptanalysis of Short RSA Secret Exponents*, IEEE Trans. on
  Information Theory, 1990 — the original Wiener's attack.
- J. Hastad, *Solving Simultaneous Modular Equations of Low Degree*, SIAM J.
  Computing, 1988 — the broadcast attack.
- The Cryptopals Crypto Challenges (Sets 1) — single-byte and repeating-key XOR.
- F. W. Kasiski, *Die Geheimschriften und die Dechiffrir-Kunst*, 1863 — Kasiski
  examination for polyalphabetic ciphers.

## License

MIT — see [LICENSE](LICENSE).
