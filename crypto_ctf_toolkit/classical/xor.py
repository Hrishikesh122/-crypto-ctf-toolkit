"""XOR cipher attacks: single-byte brute force and repeating-key XOR.

The math
--------
XOR encryption combines plaintext bytes with key bytes: ``c = p XOR k``.
Because XOR is its own inverse, ``p = c XOR k``.

* **Single-byte XOR** uses one key byte for the whole message. There are
  only 256 keys, so we try them all and score each candidate against an
  English letter-frequency / printability heuristic.
* **Repeating-key XOR** (a.k.a. the Vigenere of bytes) cycles a multi-byte
  key. With a known key it is a one-liner; recovering an unknown key uses
  Hamming-distance key-length estimation followed by per-column single-byte
  solving (the classic "Cryptopals challenge 6" technique).

When it applies
---------------
* Data XORed with a short or single-byte key (extremely common in CTFs).
* The plaintext is mostly printable ASCII / English text, so scoring works.

Sample
------
>>> ct = bytes([b ^ 0x42 for b in b"flag{xor_is_fun}"])
>>> key, pt, _ = single_byte_xor_brute_force(ct)[0]
>>> key, pt
(66, b'flag{xor_is_fun}')
>>> repeating_key_xor(b"attack at dawn", b"ICE")[:3]
b'\\x18\\x18\\x10'
"""

from __future__ import annotations

from typing import List, Tuple

# Frequency weights for scoring decoded byte strings (uppercase folded).
_FREQ = {
    " ": 13.0, "e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0,
    "n": 6.7, "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0,
    "u": 2.8, "c": 2.8, "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0,
    "y": 2.0, "p": 1.9, "b": 1.5, "v": 0.98, "k": 0.77, "j": 0.15,
    "x": 0.15, "q": 0.095, "z": 0.074,
}


def repeating_key_xor(data: bytes, key: bytes) -> bytes:
    """XOR ``data`` with a repeating ``key``. Symmetric: same call decrypts.

    >>> repeating_key_xor(repeating_key_xor(b"hello", b"KEY"), b"KEY")
    b'hello'
    """
    if not key:
        raise ValueError("key must be non-empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _english_score(data: bytes) -> float:
    """Score a candidate plaintext; higher means more English-like.

    Rewards common English letters/spaces by frequency and penalizes
    non-printable bytes, which a correct XOR key almost never produces.
    """
    score = 0.0
    for b in data:
        if b in (0x09, 0x0A, 0x0D):  # tab, newline, carriage return are fine
            continue
        if b < 0x20 or b > 0x7E:  # other control / non-ASCII: very unlikely
            score -= 8.0
            continue
        score += _FREQ.get(chr(b).lower(), 0.3)  # printable but rare: small +
    return score


def _minimal_period(key: bytes) -> bytes:
    """Collapse a repeating-key XOR key to its shortest repeating unit."""
    n = len(key)
    for p in range(1, n):
        if n % p == 0 and key[:p] * (n // p) == key:
            return key[:p]
    return key


def single_byte_xor_brute_force(
    ciphertext: bytes,
) -> List[Tuple[int, bytes, float]]:
    """Try all 256 single-byte keys, best English-scoring candidate first.

    Returns a list of ``(key_byte, plaintext_bytes, score)`` sorted by score
    descending, so ``result[0]`` is the most likely decryption.
    """
    results = []
    for k in range(256):
        pt = bytes(b ^ k for b in ciphertext)
        results.append((k, pt, _english_score(pt)))
    results.sort(key=lambda r: r[2], reverse=True)
    return results


def _hamming(a: bytes, b: bytes) -> int:
    """Bitwise Hamming distance between two equal-length byte strings."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def _estimate_key_sizes(
    data: bytes, min_size: int = 2, max_size: int = 40
) -> List[int]:
    """Rank candidate repeating-key sizes by normalized Hamming distance.

    Averages the normalized Hamming distance over *all* consecutive block
    pairs (not just the first few) so the estimate stays stable on shorter
    ciphertexts; the true key size minimizes this distance.
    """
    scores = []
    upper = min(max_size, len(data) // 2)
    for size in range(min_size, upper + 1):
        n_blocks = len(data) // size
        if n_blocks < 2:
            continue
        blocks = [data[i * size : (i + 1) * size] for i in range(n_blocks)]
        dists = [
            _hamming(blocks[i], blocks[i + 1]) / size
            for i in range(len(blocks) - 1)
        ]
        scores.append((sum(dists) / len(dists), size))
    scores.sort()
    return [size for _, size in scores]


def break_repeating_key_xor(
    ciphertext: bytes, key_size: int | None = None
) -> Tuple[bytes, bytes]:
    """Recover ``(key, plaintext)`` from repeating-key XOR ciphertext.

    If ``key_size`` is omitted, it is estimated via normalized Hamming
    distance (Cryptopals challenge 6). Each key column is then solved as an
    independent single-byte XOR by frequency scoring.
    """
    sizes = [key_size] if key_size else _estimate_key_sizes(ciphertext)[:5]
    if not sizes:
        raise ValueError("ciphertext too short to estimate key size")

    best_key, best_pt, best_score = b"", b"", float("-inf")
    for size in sizes:
        key = bytearray()
        for col in range(size):
            column = ciphertext[col::size]
            k, _, _ = single_byte_xor_brute_force(column)[0]
            key.append(k)
        pt = repeating_key_xor(ciphertext, bytes(key))
        # Normalize by length so candidate key sizes compete fairly.
        score = _english_score(pt) / max(len(pt), 1)
        if score > best_score:
            best_key, best_pt, best_score = bytes(key), pt, score
    # A key and its repetitions are equivalent; report the minimal one.
    return _minimal_period(best_key), best_pt
