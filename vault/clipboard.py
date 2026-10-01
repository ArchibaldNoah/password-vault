"""Clipboard copy with a self-clearing timeout.

Requires the optional `pyperclip` dependency. Falls back to returning False
so callers can print the secret instead.
"""
from __future__ import annotations

import subprocess
import sys

_CLEAR_WORKER = """
import sys, time
import pyperclip
secret = sys.stdin.buffer.read().decode("utf-8")
time.sleep({delay})
if pyperclip.paste() == secret:
    pyperclip.copy("")
"""


def copy_with_autoclear(secret: str, clear_after: int = 20) -> bool:
    try:
        import pyperclip
    except ImportError:
        return False

    try:
        pyperclip.copy(secret)
    except pyperclip.PyperclipException:
        # No clipboard mechanism available (e.g. headless/no xclip/wl-clipboard).
        return False

    # Spawn a detached helper that clears the clipboard later, only if it
    # still holds our secret (so we don't clobber something the user copied
    # after us). The secret is passed over stdin, not argv, so it doesn't
    # show up in `ps`.
    proc = subprocess.Popen(
        [sys.executable, "-c", _CLEAR_WORKER.format(delay=clear_after)],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    proc.stdin.write(secret.encode("utf-8"))
    proc.stdin.close()
    return True
