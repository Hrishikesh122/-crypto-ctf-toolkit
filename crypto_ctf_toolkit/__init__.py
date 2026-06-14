"""crypto_ctf_toolkit — classical and RSA cryptographic attacks for CTF challenges.

Subpackages:
    rsa        — RSA attacks (small exponent, common modulus, Wiener, Hastad).
    classical  — classical cipher attacks (Caesar, Vigenere, XOR).
    utils      — number-theory helpers (gcd, modinv, CRT, isqrt).
"""

__version__ = "0.1.0"

from crypto_ctf_toolkit import classical, rsa, utils

__all__ = ["rsa", "classical", "utils", "__version__"]
