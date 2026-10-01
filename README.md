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
pwv gen --length 32             # standalone password generator
```

Vault location can be overridden with `--vault-path` or `PWV_VAULT_PATH`.

## Tests

```bash
pip install -e ".[dev]"
pytest
```
