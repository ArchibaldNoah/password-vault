"""Cryptographically secure password generation."""
from __future__ import annotations

import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>/?"

# Characters that are easy to misread in a terminal; excluded when
# avoid_ambiguous=True.
AMBIGUOUS = set("il1Lo0O|")


def generate(
    length: int = 20,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    if length < 4:
        raise ValueError("length must be at least 4")

    pools = []
    if use_lower:
        pools.append(LOWER)
    if use_upper:
        pools.append(UPPER)
    if use_digits:
        pools.append(DIGITS)
    if use_symbols:
        pools.append(SYMBOLS)
    if not pools:
        raise ValueError("at least one character class must be enabled")

    if avoid_ambiguous:
        pools = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in pools]

    alphabet = "".join(pools)

    while True:
        # Guarantee at least one character from every selected class.
        password = [secrets.choice(pool) for pool in pools]
        password += [secrets.choice(alphabet) for _ in range(length - len(pools))]
        secrets.SystemRandom().shuffle(password)
        candidate = "".join(password)
        if _satisfies_all_classes(candidate, pools):
            return candidate


def _satisfies_all_classes(password: str, pools: list[str]) -> bool:
    return all(any(c in pool for c in password) for pool in pools)
