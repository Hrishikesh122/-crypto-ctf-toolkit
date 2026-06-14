"""Unit tests for the classical cipher attacks."""

from crypto_ctf_toolkit.classical import (
    break_repeating_key_xor,
    caesar_brute_force,
    caesar_decrypt,
    kasiski_examination,
    repeating_key_xor,
    single_byte_xor_brute_force,
    vigenere_decrypt,
    vigenere_encrypt,
    vigenere_solve,
)


# --------------------------------------------------------------------------- #
# Caesar                                                                       #
# --------------------------------------------------------------------------- #
def test_caesar_decrypt_known():
    assert caesar_decrypt("KHOOR", 3) == "HELLO"
    # ROT13 is its own inverse.
    assert caesar_decrypt(caesar_decrypt("Attack", 13), 13) == "Attack"


def test_caesar_brute_force_finds_english():
    ct = caesar_decrypt("THE FLAG IS HERE", -7)  # encrypt with shift 7
    best_key, best_text = caesar_brute_force(ct)[0]
    assert best_key == 7
    assert best_text == "THE FLAG IS HERE"


# --------------------------------------------------------------------------- #
# Vigenere                                                                     #
# --------------------------------------------------------------------------- #
def test_vigenere_decrypt_known_vector():
    # Classic textbook vector: key "KEY" turns HELLO into RIJVS.
    assert vigenere_decrypt("RIJVS", "KEY") == "HELLO"
    assert vigenere_encrypt("HELLO", "KEY") == "RIJVS"


def test_vigenere_roundtrip_with_punctuation():
    pt = "Attack at dawn, by the river!"
    ct = vigenere_encrypt(pt, "LEMON")
    assert vigenere_decrypt(ct, "LEMON") == pt


# A passage of natural English prose (normal letter frequencies, so that
# per-column frequency analysis has real signal — unlike a pangram, whose
# uniform distribution would defeat it).
_ENGLISH_PROSE = (
    "ITISATRUTHUNIVERSALLYACKNOWLEDGEDTHATASINGLEMANINPOSSESSIONOFAGOOD"
    "FORTUNEMUSTBEINWANTOFAWIFEHOWEVERLITTLEKNOWNTHEFEELINGSORVIEWSOFSUCH"
    "AMANMAYBEONHISFIRSTENTERINGANEIGHBOURHOODTHISTRUTHISSOWELLFIXEDINTHE"
    "MINDSOFTHESURROUNDINGFAMILIESTHATHEISCONSIDEREDTHERIGHTFULPROPERTY"
    "OFSOMEONEOROTHEROFTHEIRDAUGHTERS"
)


def test_vigenere_solve_known_key_length():
    plain = _ENGLISH_PROSE
    ct = vigenere_encrypt(plain, "LEMON")
    key, recovered = vigenere_solve(ct, key_length=5)
    assert key == "LEMON"
    assert recovered == plain


def test_vigenere_solve_unknown_key_length():
    plain = (
        "WEHOLDTHESETRUTHSTOBESELFEVIDENTTHATALLMENARECREATEDEQUAL"
        "THATTHEYAREENDOWEDBYTHEIRCREATORWITHCERTAINUNALIENABLERIGHTS"
    ) * 4
    ct = vigenere_encrypt(plain, "LIBERTY")
    key, recovered = vigenere_solve(ct)
    assert key == "LIBERTY"
    assert recovered == plain


def test_kasiski_returns_candidates():
    plain = "ABCDEFGHIJ" * 10
    ct = vigenere_encrypt(plain, "KEY")
    candidates = kasiski_examination(ct)
    assert isinstance(candidates, list) and candidates
    # The true key length (3) should be among the top candidates.
    assert 3 in candidates[:5]


# --------------------------------------------------------------------------- #
# XOR                                                                          #
# --------------------------------------------------------------------------- #
def test_single_byte_xor_brute_force():
    key = 0x42
    pt = b"flag{single_byte_xor_is_classic}"
    ct = bytes(b ^ key for b in pt)
    rec_key, rec_pt, _ = single_byte_xor_brute_force(ct)[0]
    assert rec_key == key
    assert rec_pt == pt


def test_repeating_key_xor_roundtrip():
    pt = b"attack at dawn"
    ct = repeating_key_xor(pt, b"ICE")
    assert repeating_key_xor(ct, b"ICE") == pt


def test_repeating_key_xor_known_vector():
    # Cryptopals set 1 challenge 5 known-answer vector.
    pt = (
        b"Burning 'em, if you ain't quick and nimble\n"
        b"I go crazy when I hear a cymbal"
    )
    expected_hex = (
        "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324"
        "272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165"
        "286326302e27282f"
    )
    assert repeating_key_xor(pt, b"ICE").hex() == expected_hex


def test_break_repeating_key_xor():
    # Enough natural English so per-column single-byte analysis is reliable.
    pt = (
        b"It was the best of times, it was the worst of times, it was the age "
        b"of wisdom, it was the age of foolishness, it was the epoch of belief, "
        b"it was the epoch of incredulity, it was the season of light, it was "
        b"the season of darkness, it was the spring of hope, it was the winter "
        b"of despair, we had everything before us, we had nothing before us."
    )
    ct = repeating_key_xor(pt, b"SECRET")
    key, recovered = break_repeating_key_xor(ct)
    assert key == b"SECRET"
    assert recovered == pt
