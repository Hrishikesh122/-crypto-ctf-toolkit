# Worked Examples (picoCTF-style)

Four end-to-end challenges solved with `crypto-ctf-toolkit`. Each shows the
challenge framing, the reasoning that points at a specific attack, and a
runnable snippet.

---

## 1. "Cubed" — RSA with `e = 3` and a short flag

> **Given:** `n` (1024-bit), `e = 3`, and a single ciphertext `c`. The flag is
> short and there is no padding.

**Why this attack?** A tiny exponent (`e = 3`) plus a short message is the
textbook signature of the small-exponent attack: if `m^3 < n`, then `c = m^3`
exactly and we just take the integer cube root.

```python
from Crypto.Util.number import bytes_to_long, long_to_bytes
from crypto_ctf_toolkit.rsa import small_e_attack

# --- challenge setup (normally given to you) ---
m = bytes_to_long(b"picoCTF{cube_r00t_3z}")
n = 2 ** 1024 + 1234567          # any modulus far larger than m**3
e = 3
c = pow(m, e, n)
# -----------------------------------------------

recovered = small_e_attack(c, e, n)
print(long_to_bytes(recovered))   # b'picoCTF{cube_r00t_3z}'
```

If `small_e_attack` returns `None`, the message wrapped the modulus and you
need Hastad (multiple ciphertexts) instead.

---

## 2. "Broadcast" — same flag sent to three people

> **Given:** three public keys all with `e = 3` but different moduli
> `n1, n2, n3`, and three ciphertexts of the *same* plaintext.

**Why this attack?** Same small `e`, same plaintext, distinct coprime moduli,
`≥ e` ciphertexts → Hastad's broadcast attack. CRT-combine the three
congruences, then take the cube root.

```python
from Crypto.Util.number import bytes_to_long, getPrime, long_to_bytes
from crypto_ctf_toolkit.rsa import hastad_broadcast_attack

m = bytes_to_long(b"picoCTF{h4stad_br0adcast}")
e = 3
moduli = [getPrime(600) * getPrime(600) for _ in range(e)]
cts = [pow(m, e, n) for n in moduli]

recovered = hastad_broadcast_attack(cts, moduli, e)
print(long_to_bytes(recovered))   # b'picoCTF{h4stad_br0adcast}'
```

---

## 3. "Reused Modulus" — one `n`, two exponents

> **Given:** one modulus `n`, two public exponents `e1, e2` with
> `gcd(e1, e2) = 1`, and two ciphertexts `c1, c2` of the same message.

**Why this attack?** Same modulus + same plaintext + coprime exponents → the
common-modulus attack. Bezout gives `a*e1 + b*e2 = 1`, so
`c1^a * c2^b ≡ m (mod n)`.

```python
from Crypto.Util.number import bytes_to_long, getPrime, long_to_bytes
from crypto_ctf_toolkit.rsa import common_modulus_attack

p, q = getPrime(512), getPrime(512)
n = p * q
m = bytes_to_long(b"picoCTF{c0mmon_m0dulus}")
e1, e2 = 17, 65537
c1, c2 = pow(m, e1, n), pow(m, e2, n)

recovered = common_modulus_attack(c1, c2, e1, e2, n)
print(long_to_bytes(recovered))   # b'picoCTF{c0mmon_m0dulus}'
```

---

## 4. "Mystery Cipher" — repeating-key XOR with an unknown key

> **Given:** a blob of bytes that looks like text XORed with a short repeating
> key. The key is unknown.

**Why this attack?** Printable-ish output, short repeating structure → break
repeating-key XOR: estimate the key length by normalized Hamming distance,
then solve each key column as single-byte XOR via English frequency scoring.

```python
from crypto_ctf_toolkit.classical import repeating_key_xor, break_repeating_key_xor

# --- challenge setup ---
flag = b"picoCTF{r3peat1ng_x0r_1s_w3ak} and here is some filler English text "
flag += b"to give the frequency analysis enough material to work with."
ct = repeating_key_xor(flag, b"K3Y")
# -----------------------

key, plaintext = break_repeating_key_xor(ct)
print(key)        # b'K3Y'
print(plaintext)  # original flag + filler
```

> **Bonus — single-byte XOR.** If the key is just one byte, use
> `single_byte_xor_brute_force(ct)[0]` to get the best `(key, plaintext, score)`
> directly.

---

### Quick reference: which attack did each challenge need?

| Challenge        | Tell-tale signs                                   | Attack used                 |
|------------------|---------------------------------------------------|-----------------------------|
| Cubed            | `e = 3`, one ciphertext, short flag               | `small_e_attack`            |
| Broadcast        | small `e`, ≥ `e` ciphertexts, distinct moduli     | `hastad_broadcast_attack`   |
| Reused Modulus   | same `n`, two coprime `e`, same plaintext         | `common_modulus_attack`     |
| Mystery Cipher   | printable text, short repeating key               | `break_repeating_key_xor`   |
