"""Number-theory utilities shared by the attack modules."""

from crypto_ctf_toolkit.utils.number_theory import (
    crt,
    egcd,
    gcd,
    isqrt,
    modinv,
)

__all__ = ["gcd", "egcd", "modinv", "crt", "isqrt"]
