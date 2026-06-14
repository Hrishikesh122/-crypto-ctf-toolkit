"""Common-modulus attack on RSA.

The math
--------
Suppose the *same* message ``m`` is encrypted under the *same* modulus ``n``
but with two different public exponents ``e1`` and ``e2``::

    c1 = m^e1 mod n
    c2 = m^e2 mod n

If ``gcd(e1, e2) == 1`` then, by Bezout's identity, there exist integers
``a, b`` with::

    a*e1 + b*e2 = 1

Therefore::

    c1^a * c2^b = m^(a*e1) * m^(b*e2) = m^(a*e1 + b*e2) = m^1 = m   (mod n)

One of ``a``/``b`` is negative, so the corresponding ciphertext is replaced
by its modular inverse before exponentiation. No factoring of ``n`` needed.

When it applies
---------------
* Two ciphertexts of the *same plaintext*.
* Encrypted under the *same modulus* ``n``.
* With *coprime* public exponents ``e1`` and ``e2``.
  (Reusing one modulus for multiple users is the classic setup.)

Sample
------
>>> from Crypto.Util.number import bytes_to_long, long_to_bytes
>>> m = bytes_to_long(b"shared secret")
>>> n = 2 ** 2048 + 981   # any modulus larger than m
>>> e1, e2 = 17, 65537
>>> c1, c2 = pow(m, e1, n), pow(m, e2, n)
>>> long_to_bytes(common_modulus_attack(c1, c2, e1, e2, n))
b'shared secret'
"""

from __future__ import annotations

from crypto_ctf_toolkit.utils.number_theory import egcd, modinv


def common_modulus_attack(c1: int, c2: int, e1: int, e2: int, n: int) -> int:
    """Recover ``m`` shared between ``c1 = m**e1`` and ``c2 = m**e2`` mod ``n``.

    Parameters
    ----------
    c1, c2 : int
        Ciphertexts of the same message under exponents ``e1``, ``e2``.
    e1, e2 : int
        Coprime public exponents (``gcd(e1, e2) == 1``).
    n : int
        The shared modulus.

    Raises
    ------
    ValueError
        If ``e1`` and ``e2`` are not coprime (the attack cannot proceed).
    """
    g, a, b = egcd(e1, e2)
    if g != 1:
        raise ValueError(
            f"common-modulus attack requires gcd(e1, e2) == 1, got {g}"
        )

    # Bezout coefficients a, b satisfy a*e1 + b*e2 == 1; one is negative,
    # so substitute the affected ciphertext with its modular inverse.
    if a < 0:
        c1 = modinv(c1, n)
        a = -a
    if b < 0:
        c2 = modinv(c2, n)
        b = -b

    return (pow(c1, a, n) * pow(c2, b, n)) % n
