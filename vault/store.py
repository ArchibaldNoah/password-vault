"""Vault file format and CRUD operations.

File layout (JSON): a plaintext header (KDF params + salt + nonce) plus a
base64 ciphertext blob. The header never contains secrets - only the public
parameters needed to re-derive the key and decrypt.
"""
from __future__ import annotations

import base64
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

from vault.crypto import KdfParams, DecryptionError, decrypt, derive_key, encrypt, new_salt

FORMAT_VERSION = 1
DEFAULT_VAULT_PATH = Path.home() / ".password-vault" / "vault.json"


class VaultExistsError(Exception):
    pass


class VaultNotFoundError(Exception):
    pass


class EntryNotFoundError(Exception):
    pass


class EntryExistsError(Exception):
    pass


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, stat.S_IRWXU)  # 0700, owner-only
    tmp = path.with_suffix(path.suffix + f".tmp-{os.getpid()}")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)  # 0600, owner-only
    os.replace(tmp, path)


class Vault:
    def __init__(self, path: Path, key: bytes, salt: bytes, params: KdfParams, entries: dict[str, Any]):
        self.path = path
        self._key = key
        self._salt = salt
        self._params = params
        self.entries = entries

    @classmethod
    def create(cls, path: Path, master_password: str, params: KdfParams | None = None) -> "Vault":
        if path.exists():
            raise VaultExistsError(f"vault already exists at {path}")
        params = params or KdfParams()
        salt = new_salt()
        key = derive_key(master_password, salt, params)
        vault = cls(path, key, salt, params, entries={})
        vault.save()
        return vault

    @classmethod
    def unlock(cls, path: Path, master_password: str) -> "Vault":
        if not path.exists():
            raise VaultNotFoundError(f"no vault at {path}")
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)

        if doc.get("version") != FORMAT_VERSION:
            raise DecryptionError(f"unsupported vault format version: {doc.get('version')!r}")

        params = KdfParams.from_dict(doc["kdf"])
        salt = _b64d(doc["salt"])
        nonce = _b64d(doc["nonce"])
        ciphertext = _b64d(doc["ciphertext"])

        key = derive_key(master_password, salt, params)
        plaintext = decrypt(key, nonce, ciphertext)
        data = json.loads(plaintext.decode("utf-8"))
        return cls(path, key, salt, params, entries=data["entries"])

    def save(self) -> None:
        plaintext = json.dumps({"entries": self.entries}).encode("utf-8")
        nonce, ciphertext = encrypt(self._key, plaintext)
        doc = {
            "version": FORMAT_VERSION,
            "kdf": self._params.to_dict(),
            "salt": _b64e(self._salt),
            "cipher": "aes-256-gcm",
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
        }
        _atomic_write(self.path, json.dumps(doc, indent=2).encode("utf-8"))

    def change_master_password(self, new_password: str) -> None:
        new_salt_bytes = new_salt()
        self._key = derive_key(new_password, new_salt_bytes, self._params)
        self._salt = new_salt_bytes
        self.save()

    def add_entry(
        self,
        name: str,
        password: str,
        username: str = "",
        url: str = "",
        notes: str = "",
        overwrite: bool = False,
    ) -> None:
        if name in self.entries and not overwrite:
            raise EntryExistsError(f"entry {name!r} already exists (use --force to overwrite)")
        now = time.time()
        created_at = self.entries.get(name, {}).get("created_at", now)
        self.entries[name] = {
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "created_at": created_at,
            "updated_at": now,
        }
        self.save()

    def get_entry(self, name: str) -> dict[str, Any]:
        try:
            return self.entries[name]
        except KeyError:
            raise EntryNotFoundError(f"no entry named {name!r}") from None

    def remove_entry(self, name: str) -> None:
        try:
            del self.entries[name]
        except KeyError:
            raise EntryNotFoundError(f"no entry named {name!r}") from None
        self.save()

    def list_names(self) -> list[str]:
        return sorted(self.entries.keys())
