"""Caesar (shift) cipher attack by brute force.

The math
--------
The Caesar cipher shifts each letter by a fixed key ``k`` in ``0..25``::

    c = (p + k) mod 26

There are only 26 possible keys, so the cipher is trivially broken by trying
all of them and scoring the results. We score candidates with a small
English-frequency heuristic (presence of common short words and letter
frequencies) so the most plausible plaintext floats to the top.

When it applies
---------------
* Any monoalphabetic shift cipher (ROT-n, including ROT13).
* Text is alphabetic English (the scorer assumes English frequencies).

Sample
------
>>> caesar_decrypt("KHOOR", 3)
'HELLO'
>>> best_key, best_text = caesar_brute_force("WKH IODJ LV KHUH")[0]
>>> best_text
'THE FLAG IS HERE'
"""

from __future__ import annotations

from typing import List, Tuple

# Relative frequency of letters in typical English text (percent).
_ENGLISH_FREQ = {
    "a": 8.2, "b": 1.5, "c": 2.8, "d": 4.3, "e": 12.7, "f": 2.2,
    "g": 2.0, "h": 6.1, "i": 7.0, "j": 0.15, "k": 0.77, "l": 4.0,
    "m": 2.4, "n": 6.7, "o": 7.5, "p": 1.9, "q": 0.095, "r": 6.0,
    "s": 6.3, "t": 9.1, "u": 2.8, "v": 0.98, "w": 2.4, "x": 0.15,
    "y": 2.0, "z": 0.074,
}


def caesar_decrypt(text: str, key: int) -> str:
    """Decrypt ``text`` with a known Caesar shift ``key`` (case-preserving).

    Non-alphabetic characters are passed through unchanged.
    """
    out = []
    for ch in text:
        if ch.isupper():
            out.append(chr((ord(ch) - 65 - key) % 26 + 65))
        elif ch.islower():
            out.append(chr((ord(ch) - 97 - key) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def _english_score(text: str) -> float:
    """Higher is more English-like (sum of letter frequencies)."""
    return sum(_ENGLISH_FREQ.get(ch.lower(), 0.0) for ch in text)


def caesar_brute_force(ciphertext: str) -> List[Tuple[int, str]]:
    """Try all 26 shifts and return ``(key, plaintext)`` best-scored first.

    The first element of the returned list is the most plausible English
    decryption according to a letter-frequency heuristic.

    >>> caesar_brute_force("WKH IODJ LV KHUH")[0][0]
    3
    """
    candidates = [(k, caesar_decrypt(ciphertext, k)) for k in range(26)]
    candidates.sort(key=lambda kv: _english_score(kv[1]), reverse=True)
    return candidates
