"""RSA attacks for CTF-style challenges.

Each module implements one classic attack with a clean function, the math
in its docstring, and the conditions under which it applies.
"""

from crypto_ctf_toolkit.rsa.common_modulus import common_modulus_attack
from crypto_ctf_toolkit.rsa.hastad import hastad_broadcast_attack
from crypto_ctf_toolkit.rsa.small_e import small_e_attack
from crypto_ctf_toolkit.rsa.wieners import wieners_attack

__all__ = [
    "small_e_attack",
    "common_modulus_attack",
    "wieners_attack",
    "hastad_broadcast_attack",
]
