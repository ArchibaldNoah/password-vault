import json

import pytest

from vault import throttle


@pytest.fixture
def vault_path(tmp_path):
    return tmp_path / "vault.json"


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(throttle.time, "time", lambda: now[0])
    return now


def fail(vault_path, times):
    for _ in range(times):
        throttle.record_failure(vault_path)


def test_no_delay_without_state(vault_path):
    assert throttle.remaining_delay(vault_path) == 0


def test_free_attempts_have_no_delay(vault_path, clock):
    fail(vault_path, throttle.FREE_ATTEMPTS)
    assert throttle.remaining_delay(vault_path) == 0


def test_delay_escalates_by_doubling(clock):
    free = throttle.FREE_ATTEMPTS
    assert [throttle._delay_for(free + n) for n in (1, 2, 3, 4)] == [1, 2, 4, 8]


def test_delay_is_capped(vault_path, clock):
    assert throttle._delay_for(1000) == throttle.MAX_DELAY
    fail(vault_path, 50)
    assert throttle.remaining_delay(vault_path) == throttle.MAX_DELAY


def test_delay_expires_as_time_passes(vault_path, clock):
    fail(vault_path, throttle.FREE_ATTEMPTS + 3)  # 4s delay
    assert throttle.remaining_delay(vault_path) == 4
    clock[0] += 1.5
    assert throttle.remaining_delay(vault_path) == 3  # ceil(2.5)
    clock[0] += 3
    assert throttle.remaining_delay(vault_path) == 0


@pytest.mark.parametrize(
    "content",
    ["not json", "{}", '{"failures": "x", "last_failure": 1}', "[]", ""],
)
def test_corrupt_state_is_treated_as_no_failures(vault_path, content):
    throttle._state_path(vault_path).write_text(content)
    assert throttle.remaining_delay(vault_path) == 0


def test_record_failure_recovers_from_corrupt_state(vault_path, clock):
    throttle._state_path(vault_path).write_text("garbage")
    throttle.record_failure(vault_path)
    data = json.loads(throttle._state_path(vault_path).read_text())
    assert data == {"failures": 1, "last_failure": 1000.0}


def test_reset_clears_state_and_tolerates_missing_file(vault_path, clock):
    fail(vault_path, 5)
    throttle.reset(vault_path)
    assert not throttle._state_path(vault_path).exists()
    assert throttle.remaining_delay(vault_path) == 0
    throttle.reset(vault_path)  # no file: must not raise


def test_record_failure_swallows_write_errors(tmp_path):
    missing_dir = tmp_path / "nope" / "vault.json"
    throttle.record_failure(missing_dir)  # must not raise
