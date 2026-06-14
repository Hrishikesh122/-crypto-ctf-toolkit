"""Number-theory primitives used across the toolkit.

Everything here is pure-Python and dependency-free so the attack modules
can rely on it without pulling in heavyweight libraries. Where Python's
standard library already provides a correct implementation (e.g.
:func:`math.gcd`, :func:`math.isqrt` on 3.8+), we wrap it for a stable,
self-documenting API.
"""

from __future__ import annotations

import math
from typing import Iterable, List, Tuple


def gcd(a: int, b: int) -> int:
    """Return the greatest common divisor of ``a`` and ``b``.

    Thin wrapper over :func:`math.gcd` for a consistent toolkit API.

    >>> gcd(462, 1071)
    21
    """
    return math.gcd(a, b)


def egcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended Euclidean algorithm.

    Returns a tuple ``(g, x, y)`` such that ``a*x + b*y == g`` where
    ``g == gcd(a, b)``. This is the workhorse behind modular inverses
    and the common-modulus attack.

    >>> g, x, y = egcd(240, 46)
    >>> g
    2
    >>> 240 * x + 46 * y == g
    True
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    """Return the modular inverse of ``a`` modulo ``m``.

    That is, the unique ``x`` in ``[0, m)`` with ``a*x ≡ 1 (mod m)``.
    Raises :class:`ValueError` when no inverse exists (``gcd(a, m) != 1``).

    >>> modinv(3, 11)
    4
    >>> (3 * 4) % 11
    1
    """
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m} (gcd={g})")
    return x % m


def crt(residues: Iterable[int], moduli: Iterable[int]) -> Tuple[int, int]:
    """Chinese Remainder Theorem for pairwise-coprime moduli.

    Given congruences ``x ≡ residues[i] (mod moduli[i])`` returns
    ``(x, M)`` where ``M`` is the product of the moduli and ``x`` is the
    unique solution in ``[0, M)``.

    The moduli must be pairwise coprime (a :class:`ValueError` is raised
    otherwise). This is the heart of Hastad's broadcast attack.

    >>> crt([2, 3, 2], [3, 5, 7])
    (23, 105)
    """
    residues = list(residues)
    moduli = list(moduli)
    if len(residues) != len(moduli):
        raise ValueError("residues and moduli must have equal length")

    M = 1
    for m in moduli:
        M *= m

    x = 0
    for r, m in zip(residues, moduli):
        Mi = M // m
        # Mi must be invertible mod m, which holds iff the moduli are coprime.
        try:
            inv = modinv(Mi, m)
        except ValueError as exc:
            raise ValueError("moduli must be pairwise coprime") from exc
        x += r * Mi * inv
    return x % M, M


def isqrt(n: int) -> int:
    """Return the integer square root: ``floor(sqrt(n))``.

    Wrapper over :func:`math.isqrt`, exact for arbitrarily large integers
    (no floating-point rounding). Used to detect perfect cubes/squares in
    the small-exponent and Fermat-style attacks.

    >>> isqrt(15)
    3
    >>> isqrt(16)
    4
    """
    if n < 0:
        raise ValueError("isqrt is undefined for negative numbers")
    return math.isqrt(n)


def iroot(n: int, k: int) -> Tuple[int, bool]:
    """Return ``(r, exact)`` where ``r == floor(n ** (1/k))``.

    ``exact`` is ``True`` iff ``r**k == n``. Uses integer arithmetic only,
    so it stays correct for the thousand-bit integers seen in RSA. Powers
    the cube-root / e-th-root step of the small-exponent and Hastad attacks.

    >>> iroot(27, 3)
    (3, True)
    >>> iroot(28, 3)
    (3, False)
    """
    if n < 0:
        raise ValueError("iroot is undefined for negative numbers")
    if k < 1:
        raise ValueError("k must be >= 1")
    if n == 0:
        return 0, True
    if k == 1:
        return n, True

    # Integer Newton's method for f(x) = x**k - n. Start from an upper bound
    # (2**ceil(bits/k) >= the true root) and iterate; the sequence decreases
    # monotonically to floor(n**(1/k)) with quadratic convergence, so this is
    # fast even for thousand-bit integers.
    x = 1 << ((n.bit_length() + k - 1) // k)
    while True:
        t = ((k - 1) * x + n // x ** (k - 1)) // k
        if t >= x:
            break
        x = t
    return x, x ** k == n


def continued_fraction(num: int, den: int) -> List[int]:
    """Return the continued-fraction expansion of ``num/den``.

    >>> continued_fraction(17, 5)
    [3, 2, 2]
    """
    cf = []
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den
    return cf


def convergents(cf: List[int]) -> Iterable[Tuple[int, int]]:
    """Yield successive ``(numerator, denominator)`` convergents of a CF.

    Used by Wiener's attack to test each convergent of ``e/n`` as a
    candidate ``k/d``.

    >>> list(convergents([3, 2, 2]))
    [(3, 1), (7, 2), (17, 5)]
    """
    num0, num1 = 1, 0
    den0, den1 = 0, 1
    for a in cf:
        num0, num1 = a * num0 + num1, num0
        den0, den1 = a * den0 + den1, den0
        yield num0, den0
