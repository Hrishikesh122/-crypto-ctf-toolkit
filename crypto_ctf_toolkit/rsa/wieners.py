"""Wiener's attack on RSA with a small private exponent.

The math
--------
The public/private exponents satisfy ``e*d ≡ 1 (mod φ(n))``, i.e.
``e*d - k*φ(n) = 1`` for some integer ``k``. Since ``φ(n) ≈ n`` we have::

    e/n ≈ k/d

Wiener proved that when ``d < (1/3) * n^(1/4)`` the fraction ``k/d`` appears
as one of the *convergents* of the continued-fraction expansion of ``e/n``.

For each convergent ``k/d`` we test the candidate:
``φ = (e*d - 1) / k``. If ``φ`` is an integer, then ``p`` and ``q`` are the
roots of ``x^2 - (n - φ + 1)x + n = 0``. If that quadratic has integer roots
multiplying to ``n``, we have factored the modulus and recovered ``d``.

When it applies
---------------
* The private exponent ``d`` is small: ``d < n^(1/4) / 3``.
  (Sometimes chosen to speed up decryption — a fatal mistake.)
* Standard RSA with ``e`` such that ``e*d ≡ 1 (mod φ(n))`` and
  ``e < φ(n)``; typically ``e`` is large here (close to ``n``).

Sample
------
>>> # n with a deliberately tiny d
>>> n = 90581
>>> e = 17993
>>> wieners_attack(e, n)
5  # the private exponent d
"""

from __future__ import annotations

from typing import Optional

from crypto_ctf_toolkit.utils.number_theory import (
    continued_fraction,
    convergents,
    isqrt,
)


def wieners_attack(e: int, n: int) -> Optional[int]:
    """Recover the private exponent ``d`` from a public key ``(e, n)``.

    Returns ``d`` if the attack succeeds (i.e. ``d`` was small enough),
    otherwise ``None``.

    Parameters
    ----------
    e : int
        Public exponent (typically large for vulnerable keys).
    n : int
        RSA modulus.
    """
    cf = continued_fraction(e, n)
    for k, d in convergents(cf):
        if k == 0 or d == 0:
            continue
        # e*d - 1 must be divisible by k to give an integer phi.
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k

        # Solve x^2 - (n - phi + 1)x + n = 0 for p, q.
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        root = isqrt(disc)
        if root * root != disc:
            continue
        # Integer discriminant => integer roots; verify they factor n.
        p = (b + root) // 2
        q = (b - root) // 2
        if p * q == n:
            return d
    return None
