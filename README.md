# password-vault

A small, personal, local password vault CLI. No server, no sync, no
telemetry - a single encrypted file on your own disk.

## Security design

- **Key derivation:** Argon2id (memory-hard, 64 MiB / time_cost=3 by default)
- **Encryption:** AES-256-GCM (authenticated - wrong password or a tampered
  file both fail loudly instead of silently returning garbage)
- **Storage:** one JSON file (`~/.password-vault/vault.json` by default)
  with a plaintext header (salt, KDF params, nonce) and a base64 ciphertext
  blob. Written atomically (temp file + rename) so a crash can't corrupt it.
- **Permissions:** vault directory `0700`, vault file `0600`
- The master password is never stored or logged, only held in memory for
  the duration of a command.
- **Unlock throttling:** after 2 failed unlock attempts, each further failure
  imposes an escalating delay (1s, 2s, 4s, ... capped at 300s) before the
  next attempt is accepted. State is kept in a `vault.json.attempts` file
  next to the vault and cleared on a successful unlock. This only slows
  online guessing through `pwv`; it does not protect a copied vault file
  from offline attacks - that is what Argon2id and a strong master password
  are for. Deleting the `.attempts` file bypasses it.
- Clipboard copies (via the optional `pyperclip` extra) auto-clear after 20
  seconds, and only if the clipboard still holds what we put there.

This is a personal tool, not an audited product - reasonable for protecting
your own low-stakes credentials, not a replacement for a maintained,
professionally reviewed password manager if that's what you need.

## Install

```bash
cd password-vault
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[clipboard]"
```

### Windows

Needs Python 3.10+ and Git. In PowerShell:

```powershell
git clone https://github.com/ArchibaldNoah/password-vault.git
cd password-vault
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[clipboard]"
pwv init
```

Or install straight from the repo with pipx (update with `pipx upgrade password-vault`):

```powershell
pipx install "password-vault[clipboard] @ git+https://github.com/ArchibaldNoah/password-vault.git"
```

The vault lives in `%USERPROFILE%\.password-vault\`. The `0700`/`0600`
permissions only apply on POSIX; on Windows access is governed by your user
profile's folder permissions. Everyone creates their own vault with
`pwv init` - don't share one `vault.json`.

## Usage

```bash
pwv init                       # create the vault, set master password
pwv add github -u jbrust -g     # add an entry with a generated password
pwv add github -u jbrust        # add an entry with an existing password (prompts, hidden)
pwv add github --force          # overwrite an existing entry
pwv get github                  # copies password to clipboard (20s autoclear)
pwv get github --show           # print it instead
pwv list                        # entry names only
pwv rm github
pwv shell                       # unlock once, run several commands, auto-locks after 60s idle
pwv passwd                      # change master password, re-encrypts vault
pwv passwd-all ~/vaults         # same, for every vault in a directory (shared password)
pwv gen --length 32             # standalone password generator
```

Vault location can be overridden with `--vault-path` or `PWV_VAULT_PATH`.

## Phone / read-only viewer

`web/pwv-viewer.html` is a single self-contained file (no network access, no
server) that decrypts the same `vault.json` in the browser. Put it next to
the vault on a shared drive, open it on the phone, pick the vault file and
enter the master password. It is read-only, re-locks after 60s idle or when
the tab is hidden, and hides passwords until you tap Show/Copy.

It needs a browser with WebCrypto and WebAssembly; if your drive app's
built-in viewer doesn't run it, open it in Chrome/Firefox/Safari instead.
The Argon2 implementation is [hash-wasm](https://github.com/Daninet/hash-wasm)
(MIT, vendored in `web/vendor/`). After editing `web/viewer.template.html`,
regenerate with `python3 tools/build_viewer.py`.

## Tests

```bash
pip install -e ".[dev]"
pytest
```
