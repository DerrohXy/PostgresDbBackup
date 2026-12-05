#!/usr/bin/env python3
"""
Interactively encrypt a database dump that was created OUTSIDE db_backup.py
(e.g. a manual pg_dump, a vendor export, a plain .sql file).

Prompts for:
  1. path to the dump file
  2. an encryption password (typed hidden, entered twice)
  3. destination path for the encrypted file

Uses exactly the same encryption as db_backup.py (GnuPG symmetric, AES-256, salted +
iterated SHA-512 key derivation, integrity-protected), so the result can be restored
with decrypt_dump.py or plain `gpg -d`.

Safety steps:
  * the encrypted file is written to a ".partial" file and test-decrypted; its SHA-256
    must equal the original's before it is moved into place
  * the password goes to gpg over a pipe (never on the command line or in the environment)
  * optionally offers to delete the unencrypted original afterwards

Requires: gpg (GnuPG). No other dependencies.
Exit codes: 0 ok, 1 bad input / cancelled, 2 encryption or verification failed.
"""

import getpass
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MIN_PASSWORD_LEN = 12  # same rule as db_backup.py's encryption_password
GPG_S2K_ARGS = [
    "--s2k-mode",
    "3",
    "--s2k-digest-algo",
    "SHA512",
    "--s2k-count",
    "65011712",
]
CHUNK = 1 << 20

# Formats that are already compressed: gpg compression would only waste CPU.
COMPRESSED_MAGIC = [
    (b"PGDMP", "PostgreSQL custom-format archive"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"(\xb5/\xfd", "zstd"),
    (b"PK\x03\x04", "zip"),
]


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


def sha256_of(path: Path):
    h, total = hashlib.sha256(), 0
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def detect_format(path: Path):
    """Return (description, already_compressed)."""
    with path.open("rb") as fh:
        head = fh.read(8)
    for magic, label in COMPRESSED_MAGIC:
        if head.startswith(magic):
            return label, True
    return (
        "uncompressed data (e.g. plain SQL) - will be compressed before encryption",
        False,
    )


# --------------------------------------------------------------------------
# Prompts
# --------------------------------------------------------------------------
def prompt_source() -> Path:
    src = clean_path(input("Path to the dump file to encrypt: "))
    if src.is_dir():
        fail(
            f"{src} is a directory (a pg_dump -Fd directory-format dump?). Archive it first, e.g.\n"
            f'       tar -C "{src.parent}" -cf "{src.name}.tar" "{src.name}"\n'
            "       and then encrypt the .tar file."
        )
    if not src.is_file():
        fail(f"File not found: {src}")
    if not os.access(src, os.R_OK):
        fail(f"No read permission: {src}")
    size = src.stat().st_size
    if size == 0:
        fail(f"File is empty: {src}")
    with src.open("rb") as fh:
        head = fh.read(2)
    if (src.name.lower().endswith((".gpg", ".pgp")) or head == b"\x8c\x0d") and not yes(
        "This file already looks GPG-encrypted. Encrypt it again anyway?"
    ):
        fail("Cancelled.")
    return src


def prompt_password() -> str:
    pw = getpass.getpass(
        f"New encryption password (hidden, min {MIN_PASSWORD_LEN} chars): "
    )
    if len(pw) < MIN_PASSWORD_LEN:
        fail(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    if getpass.getpass("Repeat password: ") != pw:
        fail("Passwords do not match. Nothing was written.")
    return pw


def prompt_destination(src: Path) -> Path:
    default = src.with_name(src.name + ".gpg")
    raw = input(f"Destination path for encrypted file [{default}]: ").strip()
    dest = clean_path(raw) if raw else default
    if dest.is_dir():
        dest = dest / (src.name + ".gpg")
    if dest.resolve() == src.resolve():
        fail("Destination must be different from the original file.")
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
    needed = src.stat().st_size + (1 << 20)
    if free < needed:
        fail(
            f"Not enough free space in {dest.parent}: need about {human_size(needed)}, "
            f"have {human_size(free)}."
        )
    return dest


# --------------------------------------------------------------------------
# gpg steps
# --------------------------------------------------------------------------
def passphrase_pipe(password: str) -> int:
    """Read end of a pipe holding the passphrase (keeps it out of argv/env/disk)."""
    r, w = os.pipe()
    try:
        os.write(w, (password + "\n").encode("utf-8"))
    finally:
        os.close(w)
    return r


def gpg_encrypt(src: Path, password: str, partial: Path, env: dict, compress: bool):
    """Returns (rc, stderr_text)."""
    r = passphrase_pipe(password)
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
        "--symmetric",
        "--cipher-algo",
        "AES256",
        *GPG_S2K_ARGS,
        "--compress-algo",
        "zlib" if compress else "none",
        "--output",
        str(partial),
        "--",
        str(src.resolve()),
    ]
    try:
        with tempfile.TemporaryFile() as err:
            rc = subprocess.run(
                cmd, env=env, stdout=subprocess.DEVNULL, stderr=err, pass_fds=(r,)
            ).returncode
            err.seek(0)
            return (
                rc,
                err.read().decode("utf-8", "replace").replace(password, "***").strip(),
            )
    finally:
        os.close(r)


def gpg_test_decrypt(partial: Path, password: str, env: dict):
    """Decrypt to nowhere, hashing the stream. Returns (rc, sha256_hex, byte_count, stderr_text)."""
    r = passphrase_pipe(password)
    cmd = [
        "gpg",
        "--batch",
        "--no-tty",
        "--quiet",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        str(r),
        "--decrypt",
        str(partial),
    ]
    proc = None
    try:
        with tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(
                cmd, env=env, stdout=subprocess.PIPE, stderr=err, pass_fds=(r,)
            )
            h, total = hashlib.sha256(), 0
            while chunk := proc.stdout.read(CHUNK):
                h.update(chunk)
                total += len(chunk)
            rc = proc.wait()
            err.seek(0)
            return (
                rc,
                h.hexdigest(),
                total,
                err.read().decode("utf-8", "replace").replace(password, "***").strip(),
            )
    finally:
        os.close(r)
        if proc is not None:
            if proc.stdout:
                proc.stdout.close()
            if proc.poll() is None:  # e.g. Ctrl-C mid-read
                proc.kill()
                proc.wait()


def show_gpg_error(msg: str):
    if msg:
        print(
            "\ngpg reported:\n  " + "\n  ".join(msg.splitlines()[-8:]), file=sys.stderr
        )


# --------------------------------------------------------------------------
def main() -> int:
    os.umask(0o077)  # output readable by you only
    if shutil.which("gpg") is None:
        fail(
            "gpg is not installed (Debian/Ubuntu: sudo apt install gnupg; RHEL/Fedora: sudo dnf install gnupg2)."
        )

    print("Encrypt an externally created database dump (Ctrl-C to cancel)\n")
    src = prompt_source()
    password = prompt_password()
    dest = prompt_destination(src)

    label, already_compressed = detect_format(src)
    print(f"\nDetected: {label}")
    print(f"[1/3] Fingerprinting original ({human_size(src.stat().st_size)}) ...")
    src_hash, src_size = sha256_of(src)

    partial = dest.with_name(dest.name + ".partial")
    gnupg_home = tempfile.mkdtemp(
        prefix="encrypt-gnupg-"
    )  # private (0700), removed afterwards
    env = {**os.environ, "GNUPGHOME": gnupg_home}
    try:
        print("[2/3] Encrypting (AES-256) ...")
        rc, msg = gpg_encrypt(
            src, password, partial, env, compress=not already_compressed
        )
        if rc != 0 or not partial.exists() or partial.stat().st_size == 0:
            show_gpg_error(msg)
            fail("Encryption failed. Nothing was written.", 2)

        print("[3/3] Verifying: test-decrypting and comparing with the original ...")
        rc, dec_hash, dec_size, msg = gpg_test_decrypt(partial, password, env)
        if rc != 0:
            show_gpg_error(msg)
            fail(
                "Verification failed: the encrypted file could not be decrypted. Nothing was written.",
                2,
            )
        if dec_hash != src_hash or dec_size != src_size:
            fail(
                "Verification failed: decrypted data does NOT match the original. Nothing was written.",
                2,
            )

        os.replace(partial, dest)
    finally:
        partial.unlink(missing_ok=True)  # never leave a partial/unverified file behind
        try:
            subprocess.run(
                ["gpgconf", "--kill", "all"], env=env, capture_output=True, timeout=15
            )
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.rmtree(gnupg_home, ignore_errors=True)

    out_size = dest.stat().st_size
    print(f"\nSuccess: encrypted file written to {dest}")
    print(f"  size: {human_size(src_size)} -> {human_size(out_size)}   (mode 600)")
    print(
        f"  verified: test decryption matches the original (SHA-256 {src_hash[:16]}...)"
    )
    print(
        f'\nRestore later with:\n    python3 decrypt_dump.py        (or: gpg -d "{dest.name}" > restored_dump)'
    )
    print(
        "\nKeep the password somewhere safe and separate from this machine: without it the file"
    )
    print("cannot be decrypted, and there is no recovery.")

    print(f"\nThe original {src} is still UNENCRYPTED on disk.")
    if yes("Delete the unencrypted original now?"):
        try:
            src.unlink()
            print(
                "Deleted. (Normal deletion does not guarantee the data is unrecoverable on SSDs or "
                "journaling filesystems; use an encrypted volume for sensitive data.)"
            )
        except OSError as exc:
            print(f"Could not delete original: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        sys.exit(1)
