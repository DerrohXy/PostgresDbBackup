#!/usr/bin/env python3
"""
Interactively decrypt a dump produced by db_backup.py (*.dump.gpg).

Prompts for:
  1. path to the encrypted dump
  2. the encryption password (typed hidden, never shown or logged)
  3. destination path for the decrypted dump

The password is handed to gpg over a pipe (not argv/env), output is written to a
temporary ".partial" file and only renamed into place once gpg reports success
(which also proves the file is intact), so a failed run never leaves a bad file.

Requires: gpg (GnuPG). No other dependencies.
Exit codes: 0 ok, 1 bad input / cancelled, 2 decryption failed.
"""

import getpass
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PG_CUSTOM_MAGIC = b"PGDMP"


def fail(msg: str, code: int = 1):
    print(f"\nERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def clean_path(raw: str) -> Path:
    """Tolerate surrounding quotes (drag-and-drop / copy-paste) and ~."""
    return Path(raw.strip().strip("'\"")).expanduser()


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def yes(prompt: str) -> bool:
    return input(f"{prompt} [y/N]: ").strip().lower() in ("y", "yes")


def default_output_name(src: Path) -> str:
    return (
        src.name[:-4] if src.name.lower().endswith(".gpg") else src.name + ".decrypted"
    )


def prompt_source() -> Path:
    src = clean_path(input("Path to encrypted dump: "))
    if not src.is_file():
        fail(f"File not found: {src}")
    if not os.access(src, os.R_OK):
        fail(f"No read permission: {src}")
    if src.stat().st_size == 0:
        fail(f"File is empty: {src}")
    return src


def prompt_destination(src: Path) -> Path:
    default = src.with_name(default_output_name(src))
    raw = input(f"Destination path for decrypted dump [{default}]: ").strip()
    dest = clean_path(raw) if raw else default
    if dest.is_dir():  # a folder was given: put the default filename inside it
        dest = dest / default_output_name(src)
    if dest.resolve() == src.resolve():
        fail("Destination must be different from the encrypted file.")
    if not dest.parent.exists():
        if yes(f"Directory {dest.parent} does not exist. Create it?"):
            dest.parent.mkdir(parents=True, mode=0o700)
        else:
            fail("Destination directory does not exist.")
    if not os.access(dest.parent, os.W_OK):
        fail(f"No write permission in {dest.parent}")
    if dest.exists() and not yes(f"{dest} already exists. Overwrite?"):
        fail("Cancelled; existing file left untouched.")
    free = shutil.disk_usage(dest.parent).free
    needed = src.stat().st_size
    if free < needed:
        fail(
            f"Not enough free space in {dest.parent}: need about {human_size(needed)}, "
            f"have {human_size(free)}."
        )
    return dest


def decrypt(src: Path, password: str, dest: Path) -> int:
    """Run gpg; returns gpg's exit code. Writes to dest only on success."""
    partial = dest.with_name(dest.name + ".partial")
    gnupg_home = tempfile.mkdtemp(
        prefix="decrypt-gnupg-"
    )  # private (0700), removed afterwards
    env = {**os.environ, "GNUPGHOME": gnupg_home}

    r, w = os.pipe()  # passphrase delivered through a pipe, not the command line
    try:
        os.write(w, (password + "\n").encode("utf-8"))
    finally:
        os.close(w)

    cmd = [
        "gpg",
        "--batch",
        "--yes",
        "--no-tty",
        "--quiet",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        str(r),
        "--decrypt",
        "--output",
        str(partial),
        str(src),
    ]
    try:
        with tempfile.TemporaryFile() as err:
            rc = subprocess.run(
                cmd, env=env, stdout=subprocess.DEVNULL, stderr=err, pass_fds=(r,)
            ).returncode
            err.seek(0)
            msg = err.read().decode("utf-8", "replace").replace(password, "***").strip()

        if rc != 0 or not partial.exists():
            print(
                "\ngpg reported:",
                "\n  " + "\n  ".join(msg.splitlines()[-8:]) if msg else "(no message)",
                file=sys.stderr,
            )
            return rc or 2
        os.replace(partial, dest)
        return 0
    finally:
        os.close(r)
        partial.unlink(missing_ok=True)  # never leave a partial/bad file behind
        try:
            subprocess.run(
                ["gpgconf", "--kill", "all"], env=env, capture_output=True, timeout=15
            )
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.rmtree(gnupg_home, ignore_errors=True)


def main() -> int:
    os.umask(0o077)  # decrypted dump readable by you only
    if shutil.which("gpg") is None:
        fail(
            "gpg is not installed (Debian/Ubuntu: sudo apt install gnupg; RHEL/Fedora: sudo dnf install gnupg2)."
        )

    print("Decrypt a db_backup dump (Ctrl-C to cancel)\n")
    src = prompt_source()
    password = getpass.getpass("Encryption password (hidden): ")
    if not password:
        fail("Password cannot be empty.")
    dest = prompt_destination(src)

    print(f"\nDecrypting {src.name} ({human_size(src.stat().st_size)}) ...")
    rc = decrypt(src, password, dest)
    if rc != 0:
        fail(
            "Decryption failed. Most likely the password is wrong, or the file is corrupt/truncated "
            "(it is not an encrypted dump from db_backup.py). Nothing was written.",
            2,
        )

    with dest.open("rb") as fh:
        header = fh.read(len(PG_CUSTOM_MAGIC))
    print(
        f"\nSuccess: decrypted dump written to {dest} ({human_size(dest.stat().st_size)}, mode 600)"
    )
    if header != PG_CUSTOM_MAGIC:
        print(
            "NOTE: output does not start with the PostgreSQL custom-format header (PGDMP). It decrypted "
            "fine, but it is not a pg_restore archive: if it is a plain SQL dump, restore it with "
            "psql -d <database> -f <file> instead."
        )
    print(
        f'\nRestore into an existing, empty database:\n    pg_restore --no-owner -d <database> "{dest}"'
    )
    print(
        'Preview contents without restoring:\n    pg_restore --list "{}"'.format(dest)
    )
    print(
        "(Parallel restore with -j is not supported for these dumps; sequential restore works normally.)"
    )
    print(
        "\nThe decrypted file is UNENCRYPTED - delete it as soon as you have restored."
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        sys.exit(1)
