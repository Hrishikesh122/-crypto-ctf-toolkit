"""Unit tests for the RSA attack modules, using known/constructed vectors."""

from Crypto.Util.number import bytes_to_long, getPrime, long_to_bytes

from crypto_ctf_toolkit.rsa import (
    common_modulus_attack,
    hastad_broadcast_attack,
    small_e_attack,
    wieners_attack,
)
from crypto_ctf_toolkit.utils.number_theory import crt, iroot, modinv


# --------------------------------------------------------------------------- #
# utils                                                                        #
# --------------------------------------------------------------------------- #
def test_modinv_known_vector():
    assert modinv(3, 11) == 4
    assert (3 * modinv(3, 11)) % 11 == 1


def test_crt_known_vector():
    # Classic Sun Tzu remainder problem.
    x, M = crt([2, 3, 2], [3, 5, 7])
    assert (x, M) == (23, 105)


def test_iroot_perfect_and_not():
    assert iroot(27, 3) == (3, True)
    assert iroot(28, 3) == (3, False)
    big = 123456789
    assert iroot(big**5, 5) == (big, True)


# --------------------------------------------------------------------------- #
# small-e (cube root) attack                                                   #
# --------------------------------------------------------------------------- #
def test_small_e_cube_root():
    m = bytes_to_long(b"flag{cube_root_no_padding}")
    e = 3
    n = 2 ** 2048  # huge => m**3 < n guaranteed
    c = pow(m, e, n)
    recovered = small_e_attack(c, e, n)
    assert recovered == m
    assert long_to_bytes(recovered) == b"flag{cube_root_no_padding}"


def test_small_e_returns_none_when_wrapped():
    # If m**e >= n, a real reduction happened and the attack must report it.
    m = 12345
    e = 3
    n = 1000  # forces wrap-around
    c = pow(m, e, n)
    assert small_e_attack(c, e, n) is None


# --------------------------------------------------------------------------- #
# common-modulus attack                                                        #
# --------------------------------------------------------------------------- #
def test_common_modulus():
    p, q = getPrime(512), getPrime(512)
    n = p * q
    m = bytes_to_long(b"same message two keys")
    e1, e2 = 17, 65537  # coprime
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    assert common_modulus_attack(c1, c2, e1, e2, n) == m


def test_common_modulus_rejects_non_coprime():
    try:
        common_modulus_attack(2, 3, 4, 6, 100)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for non-coprime exponents")


# --------------------------------------------------------------------------- #
# Wiener's attack                                                              #
# --------------------------------------------------------------------------- #
def test_wieners_known_small_vector():
    # Well-known small Wiener instance: d = 5.
    n = 90581
    e = 17993
    assert wieners_attack(e, n) == 5


def test_wieners_recovers_constructed_small_d():
    # Build a key with a deliberately tiny private exponent.
    p, q = getPrime(512), getPrime(512)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 3
    while True:
        try:
            e = modinv(d, phi)
        except ValueError:
            d += 2
            continue
        # d must be small enough for Wiener: d < n^(1/4) / 3.
        if d < iroot(n, 4)[0] // 3:
            break
        d += 2
    recovered = wieners_attack(e, n)
    assert recovered == d


# --------------------------------------------------------------------------- #
# Hastad's broadcast attack                                                    #
# --------------------------------------------------------------------------- #
def test_hastad_broadcast():
    m = bytes_to_long(b"broadcast to everyone")
    e = 3
    moduli = []
    while len(moduli) < e:
        n = getPrime(600) * getPrime(600)
        if all(n != x for x in moduli):
            moduli.append(n)
    cts = [pow(m, e, n) for n in moduli]
    recovered = hastad_broadcast_attack(cts, moduli, e)
    assert recovered == m
    assert long_to_bytes(recovered) == b"broadcast to everyone"


def test_hastad_requires_enough_ciphertexts():
    try:
        hastad_broadcast_attack([1, 2], [3, 5], 3)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError when fewer than e ciphertexts")
