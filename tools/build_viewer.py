"""Inline the vendored Argon2 (hash-wasm) into web/viewer.template.html.

Produces web/pwv-viewer.html: one self-contained file with no network access,
suitable for putting next to the vault file on a shared drive.
"""
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"


def main() -> None:
    template = (WEB / "viewer.template.html").read_text(encoding="utf-8")
    lib = (WEB / "vendor" / "argon2.umd.min.js").read_text(encoding="utf-8")
    assert "</script" not in lib.lower()
    out = template.replace("/*__ARGON2__*/", lib)
    (WEB / "pwv-viewer.html").write_text(out, encoding="utf-8")
    print(f"wrote {WEB / 'pwv-viewer.html'} ({len(out)} bytes)")


if __name__ == "__main__":
    main()
