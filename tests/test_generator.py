import string

import pytest

from vault.generator import generate


def test_default_length():
    assert len(generate()) == 20


def test_custom_length():
    assert len(generate(length=32)) == 32


def test_too_short_raises():
    with pytest.raises(ValueError):
        generate(length=3)


def test_no_symbols():
    password = generate(length=50, use_symbols=False)
    assert all(c in string.ascii_letters + string.digits for c in password)


def test_avoid_ambiguous():
    password = generate(length=200, avoid_ambiguous=True)
    assert not any(c in "il1Lo0O|" for c in password)


def test_no_classes_enabled_raises():
    with pytest.raises(ValueError):
        generate(use_lower=False, use_upper=False, use_digits=False, use_symbols=False)


def test_randomness():
    assert generate() != generate()
