from __future__ import annotations

import json
import select
import shlex
import sys
from pathlib import Path

import click

from vault.clipboard import copy_with_autoclear
from vault.crypto import DecryptionError
from vault import throttle
from vault.generator import generate
from vault.store import (
    DEFAULT_VAULT_PATH,
    EntryExistsError,
    EntryNotFoundError,
    Vault,
    VaultExistsError,
    VaultNotFoundError,
)


def _prompt_master_password(confirm: bool = False) -> str:
    return click.prompt(
        "Master password", hide_input=True, confirmation_prompt=confirm
    )


def _unlock(path: Path) -> Vault:
    wait = throttle.remaining_delay(path)
    if wait:
        raise click.ClickException(
            f"Too many failed attempts. Try again in {wait}s."
        )
    password = _prompt_master_password()
    try:
        vault = Vault.unlock(path, password)
    except VaultNotFoundError as exc:
        raise click.ClickException(f"{exc}. Run 'pwv init' first.")
    except DecryptionError as exc:
        throttle.record_failure(path)
        raise click.ClickException(str(exc))
    throttle.reset(path)
    return vault


def _get_vault(ctx: click.Context) -> Vault:
    """Reuse the vault unlocked by 'pwv shell', else prompt for the master password."""
    vault = ctx.obj.get("vault")
    if vault is not None:
        return vault
    return _unlock(ctx.obj["vault_path"])


@click.group()
@click.option(
    "--vault-path",
    type=click.Path(path_type=Path),
    default=DEFAULT_VAULT_PATH,
    show_default=True,
    envvar="PWV_VAULT_PATH",
    help="Path to the vault file.",
)
@click.pass_context
def main(ctx: click.Context, vault_path: Path) -> None:
    """A personal, local, encrypted password vault."""
    ctx.ensure_object(dict)
    ctx.obj["vault_path"] = vault_path


@main.command()
@click.pass_context
def init(ctx: click.Context) -> None:
    """Create a new vault and set the master password."""
    path = ctx.obj["vault_path"]
    password = _prompt_master_password(confirm=True)
    if len(password) < 12:
        click.confirm(
            "That master password is under 12 characters - continue anyway?",
            abort=True,
        )
    try:
        Vault.create(path, password)
    except VaultExistsError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"Vault created at {path}")


@main.command()
@click.argument("name")
@click.option("-u", "--username", default="", help="Username or email for this entry.")
@click.option("--url", default="", help="URL this login belongs to.")
@click.option("-n", "--notes", default="", help="Free-form notes.")
@click.option("-g", "--generate-password", "gen", is_flag=True, help="Generate a random password instead of typing one.")
@click.option("--length", default=20, show_default=True, help="Length for --generate-password.")
@click.option("--force", is_flag=True, help="Overwrite an existing entry with the same name.")
@click.pass_context
def add(ctx: click.Context, name: str, username: str, url: str, notes: str, gen: bool, length: int, force: bool) -> None:
    """Add (or overwrite with --force) an entry."""
    vault = _get_vault(ctx)
    if gen:
        password = generate(length=length)
    else:
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    try:
        vault.add_entry(name, password, username=username, url=url, notes=notes, overwrite=force)
    except EntryExistsError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"Saved {name!r}.")
    if gen:
        if copy_with_autoclear(password):
            click.echo("Generated password copied to clipboard (clears in 20s).")
        else:
            click.echo(f"Generated password: {password}")


@main.command()
@click.argument("name")
@click.option("--show", is_flag=True, help="Print the password instead of copying it to the clipboard.")
@click.pass_context
def get(ctx: click.Context, name: str, show: bool) -> None:
    """Retrieve an entry."""
    vault = _get_vault(ctx)
    try:
        entry = vault.get_entry(name)
    except EntryNotFoundError as exc:
        raise click.ClickException(str(exc))

    if entry["username"]:
        click.echo(f"username: {entry['username']}")
    if entry["url"]:
        click.echo(f"url:      {entry['url']}")
    if entry["notes"]:
        click.echo(f"notes:    {entry['notes']}")

    if show:
        click.echo(f"password: {entry['password']}")
    elif copy_with_autoclear(entry["password"]):
        click.echo("password: copied to clipboard (clears in 20s)")
    else:
        click.echo(f"password: {entry['password']}")


@main.command("list")
@click.argument("pattern", required=False, default="")
@click.pass_context
def list_(ctx: click.Context, pattern: str) -> None:
    """List entry names (no secrets), optionally filtered by PATTERN.

    PATTERN is a case-insensitive substring match on the entry name.
    """
    vault = _get_vault(ctx)
    names = vault.list_names()
    if not names:
        click.echo("(empty vault)")
        return
    if pattern:
        names = [n for n in names if pattern.lower() in n.lower()]
        if not names:
            click.echo(f"(no entries matching {pattern!r})")
            return
    for name in names:
        click.echo(name)


@main.command()
@click.argument("name")
@click.pass_context
def rm(ctx: click.Context, name: str) -> None:
    """Delete an entry."""
    vault = _get_vault(ctx)
    try:
        vault.remove_entry(name)
    except EntryNotFoundError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"Deleted {name!r}.")


@main.command()
@click.pass_context
def passwd(ctx: click.Context) -> None:
    """Change the master password (re-encrypts the whole vault)."""
    vault = _get_vault(ctx)
    new_password = click.prompt("New master password", hide_input=True, confirmation_prompt=True)
    vault.change_master_password(new_password)
    click.echo("Master password changed.")


def _find_vaults(directory: Path) -> list[Path]:
    """Vault files directly inside directory; other files are ignored."""
    found = []
    for path in sorted(directory.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and {"version", "kdf", "ciphertext"} <= doc.keys():
            found.append(path)
    return found


@main.command("passwd-all")
@click.argument("directory", type=click.Path(exists=True, file_okay=False, path_type=Path))
def passwd_all(directory: Path) -> None:
    """Change the master password of every vault in DIRECTORY.

    All vaults must share the current password. If any of them cannot be
    unlocked, none is changed.
    """
    paths = _find_vaults(directory)
    if not paths:
        raise click.ClickException(f"No vaults found in {directory}")
    click.echo(f"Found {len(paths)} vault(s): " + ", ".join(p.name for p in paths))
    for path in paths:
        wait = throttle.remaining_delay(path)
        if wait:
            raise click.ClickException(f"{path.name}: too many failed attempts. Try again in {wait}s.")

    password = click.prompt("Current master password", hide_input=True)
    vaults, failed = [], []
    for path in paths:
        try:
            vaults.append(Vault.unlock(path, password))
        except DecryptionError as exc:
            throttle.record_failure(path)
            failed.append(f"{path.name}: {exc}")
        else:
            throttle.reset(path)
    if failed:
        raise click.ClickException("Nothing changed. Could not unlock:\n  " + "\n  ".join(failed))

    new_password = click.prompt("New master password", hide_input=True, confirmation_prompt=True)
    for done, vault in enumerate(vaults):
        try:
            vault.change_master_password(new_password)
        except OSError as exc:
            changed = ", ".join(v.path.name for v in vaults[:done]) or "none"
            raise click.ClickException(
                f"Failed on {vault.path.name}: {exc}. Already on the new password: {changed}."
            )
        click.echo(f"Changed {vault.path.name}")


@main.command()
@click.option("--length", default=20, show_default=True)
@click.option("--no-symbols", is_flag=True, help="Exclude symbols.")
@click.option("--no-digits", is_flag=True, help="Exclude digits.")
@click.option("--avoid-ambiguous", is_flag=True, help="Exclude visually ambiguous characters (l, 1, O, 0, ...).")
@click.option("--show", is_flag=True, help="Print the password instead of copying it to the clipboard.")
def gen(length: int, no_symbols: bool, no_digits: bool, avoid_ambiguous: bool, show: bool) -> None:
    """Generate a random password (does not touch the vault)."""
    password = generate(
        length=length,
        use_symbols=not no_symbols,
        use_digits=not no_digits,
        avoid_ambiguous=avoid_ambiguous,
    )
    if show or not copy_with_autoclear(password):
        click.echo(password)
    else:
        click.echo("Copied to clipboard (clears in 20s).")


SHELL_EXCLUDED = {"init", "shell", "passwd-all"}


def _read_line(prompt: str, timeout: float) -> str | None:
    """Read one line from stdin; raise TimeoutError if idle, return None on EOF."""
    click.echo(prompt, nl=False)
    try:
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
    except (OSError, ValueError):
        ready = [sys.stdin]  # stdin has no real fd (e.g. test runner): just read
    if not ready:
        raise TimeoutError
    line = sys.stdin.readline()
    return line or None


@main.command()
@click.option("--timeout", default=60, show_default=True, help="Lock and exit after this many idle seconds.")
@click.pass_context
def shell(ctx: click.Context, timeout: int) -> None:
    """Unlock once, then run several commands without re-entering the master password."""
    ctx.obj["vault"] = _unlock(ctx.obj["vault_path"])
    click.echo(f"Unlocked. Locks after {timeout}s idle. Type 'help' for commands, 'exit' to quit.")
    try:
        while True:
            try:
                line = _read_line("pwv> ", timeout)
            except TimeoutError:
                click.echo("\nLocked (idle timeout).")
                return
            except KeyboardInterrupt:
                click.echo("\nLocked.")
                return
            if line is None:
                click.echo()
                return
            try:
                argv = shlex.split(line)
            except ValueError as exc:
                click.echo(f"Error: {exc}", err=True)
                continue
            if not argv:
                continue
            name, args = argv[0], argv[1:]
            if name in ("exit", "quit"):
                return
            cmd = main.commands.get(name)
            if name == "help" or cmd is None or name in SHELL_EXCLUDED:
                if name != "help":
                    click.echo(f"Unknown command: {name}", err=True)
                available = sorted(set(main.commands) - SHELL_EXCLUDED)
                click.echo("Commands: " + ", ".join(available) + ", help, exit")
                continue
            try:
                cmd.main(args=args, prog_name=name, standalone_mode=False, obj=ctx.obj)
            except click.Abort:
                click.echo("Aborted.", err=True)
            except click.ClickException as exc:
                exc.show()
    finally:
        ctx.obj.pop("vault", None)


if __name__ == "__main__":
    main()
