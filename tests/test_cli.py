import pytest
from click.testing import CliRunner

from vault import cli
from vault.crypto import KdfParams
from vault.store import Vault

FAST_PARAMS = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


@pytest.fixture
def vault_path(tmp_path):
    path = tmp_path / "vault.json"
    vault = Vault.create(path, "master-pw", params=FAST_PARAMS)
    vault.add_entry("github", "s3cret", username="jb")
    return path


def run(vault_path, args, input):
    return CliRunner().invoke(cli.main, ["--vault-path", str(vault_path), *args], input=input)


def test_shell_prompts_for_master_password_once(vault_path):
    result = run(vault_path, ["shell"], "master-pw\nlist\nget github --show\nexit\n")
    assert result.exit_code == 0
    assert result.output.count("Master password") == 1
    assert "github" in result.output
    assert "password: s3cret" in result.output


def test_shell_handles_quoted_names_and_errors(vault_path):
    result = run(vault_path, ["shell"], "master-pw\nget 'no such' --show\nlist\nexit\n")
    assert result.exit_code == 0
    assert "no such" in result.output
    assert "github" in result.output  # shell keeps running after an error


def test_shell_rejects_init_and_unknown(vault_path):
    result = run(vault_path, ["shell"], "master-pw\ninit\nbogus\nexit\n")
    assert "Unknown command: init" in result.output
    assert "Unknown command: bogus" in result.output


def test_shell_wrong_master_password(vault_path):
    result = run(vault_path, ["shell"], "wrong\n")
    assert result.exit_code != 0
    assert "pwv>" not in result.output


def test_shell_locks_on_idle_timeout(vault_path, monkeypatch):
    def timed_out(prompt, timeout):
        raise TimeoutError

    monkeypatch.setattr(cli, "_read_line", timed_out)
    result = run(vault_path, ["shell"], "master-pw\n")
    assert result.exit_code == 0
    assert "Locked (idle timeout)" in result.output


def test_shell_exits_on_eof(vault_path):
    result = run(vault_path, ["shell"], "master-pw\n")
    assert result.exit_code == 0


def test_list_filters_by_substring(vault_path):
    result = run(vault_path, ["list", "GIT"], "master-pw\n")
    assert result.exit_code == 0
    assert "github" in result.output
    result = run(vault_path, ["list", "nomatch"], "master-pw\n")
    assert "no entries matching" in result.output
    assert "github" not in result.output


def test_commands_outside_shell_still_prompt(vault_path):
    result = run(vault_path, ["list"], "master-pw\n")
    assert result.exit_code == 0
    assert "github" in result.output


def test_failed_unlocks_trigger_escalating_delay(vault_path):
    for _ in range(2):  # free attempts
        assert "Too many" not in run(vault_path, ["list"], "wrong\n").output
    run(vault_path, ["list"], "wrong\n")  # 3rd failure starts the delay
    result = run(vault_path, ["list"], "master-pw\n")
    assert result.exit_code != 0
    assert "Too many failed attempts" in result.output


def test_successful_unlock_resets_failures(vault_path):
    run(vault_path, ["list"], "wrong\n")
    assert run(vault_path, ["list"], "master-pw\n").exit_code == 0
    assert not vault_path.with_name(vault_path.name + ".attempts").exists()


def _make_vaults(directory, passwords):
    for name, password in passwords.items():
        Vault.create(directory / name, password, params=FAST_PARAMS)


def test_passwd_all_changes_every_vault(tmp_path):
    _make_vaults(tmp_path, {"a.json": "old-pw", "b.json": "old-pw"})
    (tmp_path / "other.json").write_text("{}")
    result = CliRunner().invoke(cli.main, ["passwd-all", str(tmp_path)], input="old-pw\nnew-pw\nnew-pw\n")
    assert result.exit_code == 0, result.output
    Vault.unlock(tmp_path / "a.json", "new-pw")
    Vault.unlock(tmp_path / "b.json", "new-pw")
    assert (tmp_path / "other.json").read_text() == "{}"


def test_passwd_all_changes_nothing_if_one_fails(tmp_path):
    _make_vaults(tmp_path, {"a.json": "old-pw", "b.json": "different"})
    before = (tmp_path / "a.json").read_bytes()
    result = CliRunner().invoke(cli.main, ["passwd-all", str(tmp_path)], input="old-pw\n")
    assert result.exit_code != 0
    assert "b.json" in result.output
    assert (tmp_path / "a.json").read_bytes() == before
