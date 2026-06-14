"""Small public-exponent (e-th root) attack on textbook RSA.

The math
--------
RSA encrypts a message ``m`` as ``c = m^e mod n``. When the public exponent
``e`` is tiny (classically ``e = 3``) and the message is short enough that
``m^e < n``, *no modular reduction actually happens*: ``c == m^e`` as plain
integers. Recovering ``m`` is then just taking the integer ``e``-th root of
``c`` — no factoring of ``n`` required.

When it applies
---------------
* ``e`` is small (3, 5, 7, ...).
* The plaintext is short relative to ``n`` so that ``m^e < n``.
  (Common when a short flag is encrypted without padding.)
* If padding were used (OAEP/PKCS#1 v1.5) ``m`` would be large and this
  fails — that is exactly why padding exists.

Sample
------
>>> from Crypto.Util.number import bytes_to_long, long_to_bytes
>>> m = bytes_to_long(b"flag{cube}")
>>> n = 2 ** 2048          # huge modulus, definitely m**3 < n
>>> e = 3
>>> c = pow(m, e, n)
>>> recovered = small_e_attack(c, e, n)
>>> long_to_bytes(recovered)
b'flag{cube}'
"""

from __future__ import annotations

from typing import Optional

from crypto_ctf_toolkit.utils.number_theory import iroot


def small_e_attack(c: int, e: int, n: int) -> Optional[int]:
    """Recover ``m`` from ``c = m**e mod n`` assuming ``m**e < n``.

    Returns the recovered integer message, or ``None`` if ``c`` is not a
    perfect ``e``-th power (meaning the assumption ``m**e < n`` did not hold
    and a wrap-around occurred).

    Parameters
    ----------
    c : int
        The ciphertext ``m**e mod n``.
    e : int
        The (small) public exponent.
    n : int
        The RSA modulus. Used only as a sanity bound; not factored.
    """
    if e < 1:
        raise ValueError("e must be >= 1")
    root, exact = iroot(c, e)
    if exact and pow(root, e, n) == c % n:
        return root
    return None
