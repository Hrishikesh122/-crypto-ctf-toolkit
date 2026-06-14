"""Hastad's broadcast attack on RSA.

The math
--------
Suppose the *same* message ``m`` is sent to ``e`` different recipients, each
with public exponent ``e`` but a *different* modulus ``n_i``::

    c_i = m^e mod n_i      for i = 1 .. e

If the moduli are pairwise coprime (they almost always are — distinct random
RSA keys share no factors), the Chinese Remainder Theorem combines the
congruences into a single one modulo ``N = n_1 * n_2 * ... * n_e``::

    C ≡ m^e (mod N)

Because ``m < n_i`` for every ``i``, we have ``m^e < N``, so again no
reduction occurred: ``C == m^e`` as a plain integer. Taking the integer
``e``-th root of ``C`` recovers ``m``.

When it applies
---------------
* The *same plaintext* (no per-recipient randomized padding) is encrypted
  ``e`` or more times.
* All recipients share the *same small exponent* ``e``.
* Recipients use *distinct, pairwise-coprime* moduli.
* You have at least ``e`` ciphertext/modulus pairs.

Sample
------
>>> from Crypto.Util.number import bytes_to_long, long_to_bytes
>>> m = bytes_to_long(b"broadcast!")
>>> e = 3
>>> mods = [2**1024 + 643, 2**1024 + 645, 2**1024 + 651]
>>> cts = [pow(m, e, n) for n in mods]
>>> long_to_bytes(hastad_broadcast_attack(cts, mods, e))
b'broadcast!'
"""

from __future__ import annotations

from typing import List, Optional, Sequence

from crypto_ctf_toolkit.utils.number_theory import crt, iroot


def hastad_broadcast_attack(
    ciphertexts: Sequence[int],
    moduli: Sequence[int],
    e: int,
) -> Optional[int]:
    """Recover ``m`` broadcast as ``c_i = m**e mod n_i`` to ``e`` recipients.

    Returns the recovered integer message, or ``None`` if the combined
    value is not a perfect ``e``-th power (e.g. too few ciphertexts, or
    padding was actually used).

    Parameters
    ----------
    ciphertexts : sequence of int
        At least ``e`` ciphertexts of the same plaintext.
    moduli : sequence of int
        The corresponding, pairwise-coprime moduli.
    e : int
        The shared small public exponent.

    Raises
    ------
    ValueError
        If fewer than ``e`` ciphertext/modulus pairs are supplied, or the
        two sequences differ in length.
    """
    cts: List[int] = list(ciphertexts)
    mods: List[int] = list(moduli)
    if len(cts) != len(mods):
        raise ValueError("ciphertexts and moduli must have equal length")
    if len(cts) < e:
        raise ValueError(
            f"need at least e={e} ciphertexts, got {len(cts)}"
        )

    # Only the first e pairs are required; extras are harmless but unused.
    combined, _ = crt(cts[:e], mods[:e])
    root, exact = iroot(combined, e)
    if exact:
        return root
    return None
