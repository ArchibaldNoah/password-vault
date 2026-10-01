import pytest

from vault.crypto import DecryptionError, KdfParams
from vault.store import EntryExistsError, EntryNotFoundError, Vault, VaultExistsError, VaultNotFoundError

FAST_PARAMS = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


@pytest.fixture
def vault_path(tmp_path):
    return tmp_path / "vault.json"


def test_create_and_unlock(vault_path):
    Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    vault = Vault.unlock(vault_path, "master-pw")
    assert vault.list_names() == []


def test_create_twice_raises(vault_path):
    Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    with pytest.raises(VaultExistsError):
        Vault.create(vault_path, "master-pw", params=FAST_PARAMS)


def test_unlock_missing_vault_raises(vault_path):
    with pytest.raises(VaultNotFoundError):
        Vault.unlock(vault_path, "master-pw")


def test_unlock_wrong_password_raises(vault_path):
    Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    with pytest.raises(DecryptionError):
        Vault.unlock(vault_path, "wrong-pw")


def test_add_get_list_entry(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    vault.add_entry("github", "s3cret", username="jbrust", url="https://github.com")

    reloaded = Vault.unlock(vault_path, "master-pw")
    assert reloaded.list_names() == ["github"]
    entry = reloaded.get_entry("github")
    assert entry["password"] == "s3cret"
    assert entry["username"] == "jbrust"


def test_add_duplicate_without_force_raises(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    vault.add_entry("github", "s3cret")
    with pytest.raises(EntryExistsError):
        vault.add_entry("github", "other")


def test_add_duplicate_with_force_overwrites(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    vault.add_entry("github", "s3cret")
    vault.add_entry("github", "new-secret", overwrite=True)
    assert vault.get_entry("github")["password"] == "new-secret"


def test_get_missing_entry_raises(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    with pytest.raises(EntryNotFoundError):
        vault.get_entry("nope")


def test_remove_entry(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    vault.add_entry("github", "s3cret")
    vault.remove_entry("github")
    assert vault.list_names() == []


def test_remove_missing_entry_raises(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    with pytest.raises(EntryNotFoundError):
        vault.remove_entry("nope")


def test_change_master_password(vault_path):
    vault = Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    vault.add_entry("github", "s3cret")
    vault.change_master_password("new-master-pw")

    with pytest.raises(DecryptionError):
        Vault.unlock(vault_path, "master-pw")

    reloaded = Vault.unlock(vault_path, "new-master-pw")
    assert reloaded.get_entry("github")["password"] == "s3cret"


def test_vault_file_permissions(vault_path):
    Vault.create(vault_path, "master-pw", params=FAST_PARAMS)
    mode = vault_path.stat().st_mode & 0o777
    assert mode == 0o600
