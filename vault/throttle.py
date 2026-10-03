"""Escalating delay after failed unlock attempts.

State lives in a small sidecar file next to the vault so it survives across
separate 'pwv' invocations. This slows down online guessing; it does not stop
offline attacks against a copied vault file (Argon2 and the password do that).
"""
from __future__ import annotations

import json
import math
import time
from pathlib import Path

FREE_ATTEMPTS = 2  # failures tolerated without any delay (typos)
MAX_DELAY = 300  # seconds


def _state_path(vault_path: Path) -> Path:
    return vault_path.with_name(vault_path.name + ".attempts")


def _delay_for(failures: int) -> int:
    if failures <= FREE_ATTEMPTS:
        return 0
    return min(2 ** (failures - FREE_ATTEMPTS - 1), MAX_DELAY)


def _load(vault_path: Path) -> tuple[int, float]:
    try:
        data = json.loads(_state_path(vault_path).read_text(encoding="utf-8"))
        return int(data["failures"]), float(data["last_failure"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0, 0.0


def remaining_delay(vault_path: Path) -> int:
    """Seconds the user must still wait before the next attempt (0 if none)."""
    failures, last = _load(vault_path)
    wait = _delay_for(failures) - (time.time() - last)
    return max(0, math.ceil(wait))


def record_failure(vault_path: Path) -> None:
    failures, _ = _load(vault_path)
    state = {"failures": failures + 1, "last_failure": time.time()}
    try:
        _state_path(vault_path).write_text(json.dumps(state), encoding="utf-8")
    except OSError:
        pass  # throttling is best-effort; never block access to the vault on it


def reset(vault_path: Path) -> None:
    try:
        _state_path(vault_path).unlink()
    except OSError:
        pass
