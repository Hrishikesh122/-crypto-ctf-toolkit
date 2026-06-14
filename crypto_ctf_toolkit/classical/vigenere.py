"""Vigenere cipher: decryption with a known key, plus Kasiski key-length
recovery and full automatic solving for an unknown key.

The math
--------
The Vigenere cipher applies a repeating-key Caesar shift. With key
``K = k_0 k_1 ... k_{L-1}`` the ``i``-th letter is enciphered as::

    c_i = (p_i + k_{i mod L}) mod 26

If the key length ``L`` is known, the ciphertext splits into ``L``
independent Caesar ciphers (one per key position), each solvable by
frequency analysis.

To find ``L`` when it is unknown we use **Kasiski examination**: repeated
substrings in the ciphertext tend to align with the same key positions, so
the distances between their occurrences are multiples of ``L``. The GCD /
most common factor of those distances reveals ``L``. We corroborate this
with the **index of coincidence** for robustness.

When it applies
---------------
* Polyalphabetic substitution with a short repeating key.
* Sufficient ciphertext length for repeats to appear (Kasiski needs a few
  hundred characters to be reliable; short texts may need the key length
  supplied explicitly).

Sample
------
>>> vigenere_decrypt("RIJVS", "KEY")
'HELLO'
>>> # automatic solve recovers the key from ciphertext alone
>>> ct = vigenere_encrypt("THEQUICKBROWNFOX" * 6, "LEMON")
>>> key, _ = vigenere_solve(ct)
>>> key
'LEMON'
"""

from __future__ import annotations

import re
from collections import Counter
from typing import List, Optional, Tuple

from crypto_ctf_toolkit.classical.caesar import _ENGLISH_FREQ


def _shift_char(ch: str, k: int, decrypt: bool) -> str:
    if not ch.isalpha():
        return ch
    base = 65 if ch.isupper() else 97
    k = -k if decrypt else k
    return chr((ord(ch) - base + k) % 26 + base)


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Encrypt ``plaintext`` under ``key`` (helper, mainly for tests/examples)."""
    return _apply_key(plaintext, key, decrypt=False)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt ``ciphertext`` with a known ``key`` (case/punctuation preserved)."""
    return _apply_key(ciphertext, key, decrypt=True)


def _apply_key(text: str, key: str, decrypt: bool) -> str:
    key = [ord(c.lower()) - 97 for c in key if c.isalpha()]
    if not key:
        raise ValueError("key must contain at least one letter")
    out = []
    j = 0
    for ch in text:
        if ch.isalpha():
            out.append(_shift_char(ch, key[j % len(key)], decrypt))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def _index_of_coincidence(text: str) -> float:
    """Probability two random letters of ``text`` are equal."""
    letters = [c.lower() for c in text if c.isalpha()]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


def kasiski_examination(ciphertext: str, max_len: int = 20) -> List[int]:
    """Estimate likely key lengths, most probable first.

    Finds repeated trigrams, takes the spacings between repeats, and ranks
    candidate lengths by how many spacings they divide (a Kasiski-style
    factor count). Returns up to ``max_len`` candidate lengths.

    >>> lengths = kasiski_examination("LXFOPVEFRNHR" * 4)
    >>> isinstance(lengths, list)
    True
    """
    letters = re.sub(r"[^A-Za-z]", "", ciphertext).upper()
    spacings: List[int] = []
    seen: dict[str, int] = {}
    for i in range(len(letters) - 2):
        tri = letters[i : i + 3]
        if tri in seen:
            spacings.append(i - seen[tri])
        seen[tri] = i

    if not spacings:
        return list(range(1, max_len + 1))

    # Score each candidate length by how many spacings it divides.
    scores: Counter[int] = Counter()
    for length in range(2, max_len + 1):
        for s in spacings:
            if s % length == 0:
                scores[length] += 1

    if not scores:
        return list(range(1, max_len + 1))
    return [length for length, _ in scores.most_common()]


def _chi_squared(column: str, k: int) -> float:
    """Chi-squared distance to English for ``column`` decrypted with shift ``k``.

    Lower is more English-like. Chi-squared compares the *whole* observed
    letter distribution against expected English frequencies, which is far
    more reliable than naively summing frequencies of the letters present.
    """
    decoded = [
        _shift_char(ch, k, decrypt=True).lower() for ch in column if ch.isalpha()
    ]
    n = len(decoded)
    if n == 0:
        return float("inf")
    counts = Counter(decoded)
    chi = 0.0
    for letter, freq in _ENGLISH_FREQ.items():
        expected = n * freq / 100.0
        observed = counts.get(letter, 0)
        chi += (observed - expected) ** 2 / expected
    return chi


def _best_shift_for_column(column: str) -> int:
    """Frequency-analysis best Caesar shift for one key column (chi-squared)."""
    return min(range(26), key=lambda k: _chi_squared(column, k))


def _minimal_period(s: str) -> str:
    """Collapse a string to its shortest repeating unit.

    ``"LIBERTYLIBERTY" -> "LIBERTY"``. A Vigenere key and its repetition are
    cryptographically identical, so we normalize to the minimal period.
    """
    n = len(s)
    for p in range(1, n):
        if n % p == 0 and s[:p] * (n // p) == s:
            return s[:p]
    return s


def vigenere_solve(
    ciphertext: str, key_length: Optional[int] = None
) -> Tuple[str, str]:
    """Recover ``(key, plaintext)`` from ciphertext alone.

    If ``key_length`` is given it is used directly; otherwise Kasiski
    examination estimates it. Each of the ``L`` columns is then solved as an
    independent Caesar cipher by English-frequency analysis.

    Returns the recovered uppercase key and the decrypted text.
    """
    letters = [c for c in ciphertext if c.isalpha()]

    if key_length is None:
        candidates = kasiski_examination(ciphertext)
        # Prefer the candidate whose per-column IoC looks most like English.
        best_len, best_ioc = 1, -1.0
        for length in candidates[:6] or [1]:
            cols = ["".join(letters[i::length]) for i in range(length)]
            avg_ioc = sum(_index_of_coincidence(c) for c in cols) / length
            if avg_ioc > best_ioc:
                best_len, best_ioc = length, avg_ioc
        key_length = best_len

    columns = ["".join(letters[i::key_length]) for i in range(key_length)]
    key_shifts = [_best_shift_for_column(col) for col in columns]
    key = "".join(chr(k + 65) for k in key_shifts)
    # A key and its repetitions decrypt identically; report the minimal one.
    key = _minimal_period(key)
    return key, vigenere_decrypt(ciphertext, key)
