"""Key derivation and authenticated encryption primitives.

KDF: Argon2id (memory-hard, resists GPU/ASIC brute force better than PBKDF2).
Cipher: AES-256-GCM (authenticated encryption - tampering/wrong-key both
raise InvalidTag, so this also doubles as the master-password check).
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32

# Argon2id parameters - tuned for an interactive CLI (well above OWASP's
# minimum of time_cost=3, memory_cost=19MiB) while still unlocking in well
# under a second on modern hardware.
DEFAULT_TIME_COST = 3
DEFAULT_MEMORY_COST = 65536  # KiB = 64 MiB
DEFAULT_PARALLELISM = 4


class DecryptionError(Exception):
    """Wrong master password or corrupted/tampered vault file."""


@dataclass(frozen=True)
class KdfParams:
    time_cost: int = DEFAULT_TIME_COST
    memory_cost: int = DEFAULT_MEMORY_COST
    parallelism: int = DEFAULT_PARALLELISM

    def to_dict(self) -> dict:
        return {
            "name": "argon2id",
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        if data.get("name") != "argon2id":
            raise DecryptionError(f"unsupported KDF: {data.get('name')!r}")
        return cls(
            time_cost=data["time_cost"],
            memory_cost=data["memory_cost"],
            parallelism=data["parallelism"],
        )


def new_salt() -> bytes:
    return os.urandom(SALT_LEN)


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=KEY_LEN,
        type=Type.ID,
    )


def encrypt(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext_with_tag)."""
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise DecryptionError("wrong master password or corrupted vault") from exc
