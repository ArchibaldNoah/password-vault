import pytest

from vault.crypto import KdfParams, DecryptionError, decrypt, derive_key, encrypt, new_salt

# Cheap params so tests run fast - production defaults live in crypto.py.
FAST_PARAMS = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_derive_key_deterministic():
    salt = new_salt()
    k1 = derive_key("correct horse", salt, FAST_PARAMS)
    k2 = derive_key("correct horse", salt, FAST_PARAMS)
    assert k1 == k2
    assert len(k1) == 32


def test_derive_key_differs_by_password():
    salt = new_salt()
    k1 = derive_key("password-a", salt, FAST_PARAMS)
    k2 = derive_key("password-b", salt, FAST_PARAMS)
    assert k1 != k2


def test_encrypt_decrypt_roundtrip():
    key = derive_key("hunter2", new_salt(), FAST_PARAMS)
    nonce, ciphertext = encrypt(key, b"top secret data")
    assert decrypt(key, nonce, ciphertext) == b"top secret data"


def test_decrypt_wrong_key_fails():
    salt = new_salt()
    key1 = derive_key("hunter2", salt, FAST_PARAMS)
    key2 = derive_key("hunter3", salt, FAST_PARAMS)
    nonce, ciphertext = encrypt(key1, b"top secret data")
    with pytest.raises(DecryptionError):
        decrypt(key2, nonce, ciphertext)


def test_decrypt_tampered_ciphertext_fails():
    key = derive_key("hunter2", new_salt(), FAST_PARAMS)
    nonce, ciphertext = encrypt(key, b"top secret data")
    tampered = bytes([ciphertext[0] ^ 0xFF]) + ciphertext[1:]
    with pytest.raises(DecryptionError):
        decrypt(key, nonce, tampered)
