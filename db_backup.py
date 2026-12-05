#!/usr/bin/env python3
"""
Weekly PostgreSQL backup: pg_dump -> encrypt (GPG, AES-256) -> local dir -> S3 -> email report.

Dumps are streamed from pg_dump straight into gpg, so an unencrypted dump never
touches the disk. Each encrypted file is then fully decrypted (in memory, to nowhere)
to verify the password, integrity and PostgreSQL archive header before upload. Files are named <name>_<UTC timestamp>.dump.gpg

Secrets/config files (all JSON, hidden, chmod 600) live in $DB_BACKUP_SECRETS_DIR
(default /etc/db-backup):

    .connections.json   list of {"name": ..., "uri": ...}
    .settings.json      backup_dir, encryption_password (+ optional tuning)
    .aws.json           S3 credentials + bucket
    .smtp.json          SMTP credentials + recipient

Exit codes: 0 = all backups OK, 1 = at least one connection failed,
            2 = configuration error, 3 = backups OK but report email failed,
            4 = another run already in progress.
"""

import fcntl
import json
import logging
import logging.handlers
import os
import re
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import getaddresses
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, urlunsplit

SECRETS_DIR = Path(os.environ.get("DB_BACKUP_SECRETS_DIR", "/etc/db-backup"))
CONNECTIONS_FILE = SECRETS_DIR / ".connections.json"
SETTINGS_FILE = SECRETS_DIR / ".settings.json"
AWS_FILE = SECRETS_DIR / ".aws.json"
SMTP_FILE = SECRETS_DIR / ".smtp.json"

LOCK_FILE = Path(tempfile.gettempdir()) / "db-backup.lock"
MAX_EMAIL_LOG_LINES = 400
MIN_ENCRYPTION_PASSWORD_LEN = 12
# Salted + iterated (SHA-512) key derivation, high iteration count to slow brute force
GPG_S2K_ARGS = [
    "--s2k-mode",
    "3",
    "--s2k-digest-algo",
    "SHA512",
    "--s2k-count",
    "65011712",
]
LOG_FORMAT = "%(asctime)s %(levelname)-8s %(message)s"

log = logging.getLogger("db_backup")


class ConfigError(Exception):
    pass


class ListHandler(logging.Handler):
    """Keeps every formatted log line in memory so it can go in the email."""

    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


# --------------------------------------------------------------------------
# Config loading
# --------------------------------------------------------------------------
def load_json(path: Path):
    if not path.is_file():
        raise ConfigError(f"Missing secrets file: {path}")
    try:
        if path.stat().st_mode & 0o077:
            log.warning(
                "%s is accessible by group/others; run: chmod 600 %s", path, path
            )
        with path.open(encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Cannot read {path}: {exc}") from exc


def require(cfg, keys, path: Path):
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path} must contain a JSON object")
    missing = [k for k in keys if not isinstance(cfg.get(k), str) or not cfg[k].strip()]
    if missing:
        raise ConfigError(
            f"{path} is missing required string field(s): {', '.join(missing)}"
        )


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "unnamed"


def load_connections():
    data = load_json(CONNECTIONS_FILE)
    if not isinstance(data, list) or not data:
        raise ConfigError(f"{CONNECTIONS_FILE} must be a non-empty JSON list")
    seen, seen_safe = set(), {}
    for i, item in enumerate(data):
        require(item, ["name", "uri"], CONNECTIONS_FILE)
        name = item["name"].strip()
        if name in seen:
            raise ConfigError(
                f"Duplicate connection name in {CONNECTIONS_FILE}: '{name}'"
            )
        seen.add(name)
        sn = safe_name(name)
        if sn in seen_safe:
            raise ConfigError(
                f"Connection names '{seen_safe[sn]}' and '{name}' collide when used in filenames"
            )
        seen_safe[sn] = name
        if not re.match(r"^postgres(ql)?://", item["uri"].strip()):
            raise ConfigError(
                f"Connection '{name}': uri must start with postgres:// or postgresql://"
            )
    return [{"name": c["name"].strip(), "uri": c["uri"].strip()} for c in data]


def load_settings():
    cfg = load_json(SETTINGS_FILE)
    require(cfg, ["backup_dir", "encryption_password"], SETTINGS_FILE)
    pw = cfg["encryption_password"]
    if len(pw) < MIN_ENCRYPTION_PASSWORD_LEN:
        raise ConfigError(
            f"{SETTINGS_FILE}: encryption_password must be at least {MIN_ENCRYPTION_PASSWORD_LEN} characters"
        )
    if "\n" in pw or "\r" in pw:
        raise ConfigError(
            f"{SETTINGS_FILE}: encryption_password must not contain line breaks"
        )
    return {
        "backup_dir": Path(cfg["backup_dir"]),
        "encryption_password": pw,
        "gpg_path": cfg.get("gpg_path") or "gpg",
        "verify_after_encrypt": bool(cfg.get("verify_after_encrypt", True)),
        "verify_timeout_seconds": int(cfg.get("verify_timeout_seconds", 3600)),
        "pg_dump_path": cfg.get("pg_dump_path") or "pg_dump",
        "pg_dump_timeout_seconds": int(cfg.get("pg_dump_timeout_seconds", 3600)),
        "local_retention_days": int(
            cfg.get("local_retention_days", 14)
        ),  # 0 = keep forever
    }


def load_aws():
    cfg = load_json(AWS_FILE)
    require(cfg, ["access_key_id", "secret_access_key", "bucket", "region"], AWS_FILE)
    prefix = (cfg.get("prefix") or "").strip("/")
    return {
        "access_key_id": cfg["access_key_id"],
        "secret_access_key": cfg["secret_access_key"],
        "session_token": cfg.get("session_token") or None,
        "bucket": cfg["bucket"],
        "region": cfg["region"],
        "prefix": f"{prefix}/" if prefix else "",
        "endpoint_url": cfg.get("endpoint_url") or None,
        # Set to null in the file to disable, or e.g. "aws:kms"
        "sse": cfg.get("server_side_encryption", "AES256"),
    }


def parse_recipients(value) -> list:
    """Accept a single address, a comma/semicolon-separated string, or a list."""
    if isinstance(value, str):
        value = [value.replace(";", ",")]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(
            f"{SMTP_FILE}: to_address must be a string (comma-separated) or list of strings"
        )
    addrs = [addr.strip() for _, addr in getaddresses(value) if addr.strip()]
    bad = [a for a in addrs if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", a)]
    if not addrs or bad:
        raise ConfigError(f"{SMTP_FILE}: invalid to_address entries: {bad or value}")
    return list(dict.fromkeys(addrs))  # de-duplicate, keep order


def load_smtp():
    cfg = load_json(SMTP_FILE)
    require(cfg, ["host", "username", "password", "from_address"], SMTP_FILE)
    to = parse_recipients(cfg.get("to_address"))
    security = str(cfg.get("security", "starttls")).lower()
    if security not in ("starttls", "ssl", "none"):
        raise ConfigError(f"{SMTP_FILE}: security must be one of starttls, ssl, none")
    default_port = {"starttls": 587, "ssl": 465, "none": 25}[security]
    return {
        "host": cfg["host"],
        "port": int(cfg.get("port", default_port)),
        "username": cfg["username"],
        "password": cfg["password"],
        "from_address": cfg["from_address"],
        "to_address": to,
        "security": security,
    }


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
@dataclass
class Result:
    name: str
    target: str
    file: str = ""
    size: int = 0
    dump_ok: bool = False
    upload_ok: bool = False
    s3_uri: str = ""
    dump_seconds: float = 0.0
    upload_seconds: float = 0.0
    verify_ok: bool = False
    verify_seconds: float = 0.0
    stage: str = ""
    error: str = ""


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def split_uri(uri: str):
    """Return (uri without password, password). Keeps the password out of `ps`."""
    parts = urlsplit(uri)
    password = unquote(parts.password) if parts.password else None
    netloc = parts.netloc
    if parts.password is not None:
        userinfo, _, hostport = parts.netloc.rpartition("@")
        netloc = f"{userinfo.split(':', 1)[0]}@{hostport}"
    clean = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return clean, password


def describe_target(uri: str) -> str:
    """host:port/dbname - never includes credentials."""
    try:
        p = urlsplit(uri)
        host = p.hostname or "?"
        port = f":{p.port}" if p.port else ""
        return f"{host}{port}/{p.path.lstrip('/') or '?'}"
    except ValueError:
        return "unparseable-uri"


def redact(text: str, uri: str) -> str:
    _, password = split_uri(uri)
    text = text.replace(uri, "<uri>")
    if password:
        for variant in {password, quote(password, safe="")}:
            text = text.replace(variant, "***")
    return text


def tail(text: str, n: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-n:])


# --------------------------------------------------------------------------
# Backup steps
# --------------------------------------------------------------------------
def check_gpg(gpg: str) -> str:
    try:
        out = subprocess.run(
            [gpg, "--version"], capture_output=True, text=True, timeout=15
        )
        if out.returncode != 0:
            raise ConfigError(f"'{gpg} --version' failed: {out.stderr.strip()}")
        return (out.stdout.splitlines() or ["gpg (unknown version)"])[0]
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError(
            f"gpg is required for encryption but is not usable ({gpg}): {exc}"
        ) from exc


def pg_dump_version(pg_dump: str) -> str:
    try:
        out = subprocess.run(
            [pg_dump, "--version"], capture_output=True, text=True, timeout=15
        )
        return out.stdout.strip() or out.stderr.strip() or "unknown"
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable ({exc})"


def passphrase_pipe(password: str) -> int:
    """Return the read end of a pipe holding the passphrase (keeps it out of argv/env/disk)."""
    r, w = os.pipe()
    try:
        os.write(w, (password + "\n").encode("utf-8"))
    finally:
        os.close(w)
    return r


def dump_database(conn: dict, settings: dict, res: Result) -> Path | None:
    """pg_dump | gpg --symmetric  ->  <name>_<stamp>.dump.gpg (no plaintext on disk)."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    final = settings["backup_dir"] / f"{safe_name(conn['name'])}_{stamp}.dump.gpg"
    partial = final.with_name(final.name + ".partial")
    clean_uri, db_password = split_uri(conn["uri"])
    enc_password = settings["encryption_password"]

    def scrub(text: str) -> str:
        return redact(text, conn["uri"]).replace(enc_password, "***")

    pg_env = os.environ.copy()
    if db_password:
        pg_env["PGPASSWORD"] = db_password
    gpg_env = os.environ.copy()
    gpg_env["GNUPGHOME"] = settings["gnupg_home"]

    timeout = settings["pg_dump_timeout_seconds"]
    pw_r = passphrase_pipe(
        enc_password
    )  # passphrase goes to gpg over a pipe: not in argv, env or on disk
    res.stage = "pg_dump + encryption"
    start = time.monotonic()
    pg = gpg = None
    try:
        pg_cmd = [
            settings["pg_dump_path"],
            "--format=custom",
            "--no-password",
            f"--dbname={clean_uri}",
        ]  # no --file: dump goes to stdout -> gpg
        gpg_cmd = [
            settings["gpg_path"],
            "--batch",
            "--yes",
            "--no-tty",
            "--quiet",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            str(pw_r),
            "--symmetric",
            "--cipher-algo",
            "AES256",
            *GPG_S2K_ARGS,
            "--compress-algo",
            "none",  # custom format is already compressed
            "--output",
            str(partial),
        ]

        with tempfile.TemporaryFile() as pg_err, tempfile.TemporaryFile() as gpg_err:
            try:
                pg = subprocess.Popen(
                    pg_cmd, env=pg_env, stdout=subprocess.PIPE, stderr=pg_err
                )
            except FileNotFoundError:
                res.error = f"pg_dump binary not found ({settings['pg_dump_path']})"
                return None
            try:
                gpg = subprocess.Popen(
                    gpg_cmd,
                    env=gpg_env,
                    stdin=pg.stdout,
                    stdout=subprocess.DEVNULL,
                    stderr=gpg_err,
                    pass_fds=(pw_r,),
                )
            except FileNotFoundError:
                pg.kill()
                pg.wait()
                res.error = f"gpg binary not found ({settings['gpg_path']})"
                return None
            finally:
                pg.stdout.close()  # so pg_dump gets SIGPIPE if gpg dies

            try:
                gpg_rc = gpg.wait(timeout=timeout)
                pg_rc = pg.wait(timeout=max(1.0, timeout - (time.monotonic() - start)))
            except subprocess.TimeoutExpired:
                for proc in (pg, gpg):
                    proc.kill()
                    proc.wait()
                res.dump_seconds = time.monotonic() - start
                res.error = f"pg_dump/encryption timed out after {timeout}s"
                return None
            res.dump_seconds = time.monotonic() - start

            pg_err.seek(0)
            gpg_err.seek(0)
            pg_msg = scrub(pg_err.read().decode("utf-8", "replace"))
            gpg_msg = scrub(gpg_err.read().decode("utf-8", "replace"))

        # gpg is checked first: if it dies early, pg_dump only fails with a broken pipe.
        if gpg_rc != 0:
            res.stage = "encryption"
            res.error = f"gpg exited {gpg_rc}: {tail(gpg_msg)}"
            return None
        if pg_rc != 0:
            res.stage = "pg_dump"
            res.error = f"pg_dump exited {pg_rc}: {tail(pg_msg)}"
            return None
        if pg_msg.strip():
            log.warning("[%s] pg_dump warnings: %s", conn["name"], tail(pg_msg))
        if not partial.exists() or partial.stat().st_size == 0:
            res.stage = "encryption"
            res.error = "encrypted output file is missing or empty"
            return None
        partial.rename(final)
    except OSError as exc:
        res.error = f"OS error during dump/encryption: {exc}"
        return None
    finally:
        os.close(pw_r)
        for proc in (
            pg,
            gpg,
        ):  # make sure nothing is left running after an unexpected error
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait()
        partial.unlink(missing_ok=True)

    res.file = str(final)
    res.size = final.stat().st_size
    res.dump_ok = True
    res.stage = ""
    log.info(
        "[%s] dump encrypted OK: %s (%s, %.1fs)",
        conn["name"],
        final.name,
        human_size(res.size),
        res.dump_seconds,
    )
    return final


def verify_dump(conn: dict, settings: dict, path: Path, res: Result) -> bool:
    """Fully decrypt the file (output discarded) and check it is a PostgreSQL custom-format archive.

    gpg exiting 0 after reading the whole stream proves the password is right and the
    ciphertext is intact (its integrity check is only evaluated at the end of the stream).
    """
    enc_password = settings["encryption_password"]
    timeout = settings["verify_timeout_seconds"]
    res.stage = "verification"
    start = time.monotonic()
    pw_r = passphrase_pipe(enc_password)
    env = os.environ.copy()
    env["GNUPGHOME"] = settings["gnupg_home"]
    cmd = [
        settings["gpg_path"],
        "--batch",
        "--no-tty",
        "--quiet",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        str(pw_r),
        "--decrypt",
        str(path),
    ]
    proc = None
    timed_out = threading.Event()
    try:
        with tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=err,
                pass_fds=(pw_r,),
                start_new_session=True,
            )  # own process group so a timeout kills any children too

            def on_timeout():
                timed_out.set()
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()

            timer = threading.Timer(timeout, on_timeout)
            timer.start()
            header, total = b"", 0
            try:
                while True:
                    chunk = proc.stdout.read(1 << 20)
                    if not chunk:
                        break
                    if len(header) < 5:
                        header += chunk[: 5 - len(header)]
                    total += len(chunk)
                rc = proc.wait()
            finally:
                timer.cancel()
                proc.stdout.close()
            err.seek(0)
            msg = redact(err.read().decode("utf-8", "replace"), conn["uri"]).replace(
                enc_password, "***"
            )
    except OSError as exc:
        res.error = f"verification could not run: {exc}"
        return False
    finally:
        os.close(pw_r)
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait()
    res.verify_seconds = time.monotonic() - start

    if timed_out.is_set():
        res.error = f"verification timed out after {timeout}s"
    elif rc != 0:
        res.error = f"decryption test failed (gpg exit {rc}; wrong password or corrupt file): {tail(msg)}"
    elif total == 0:
        res.error = "decryption test produced no data"
    elif header != b"PGDMP":
        res.error = "decrypted data is not a PostgreSQL custom-format archive (missing PGDMP header)"
    else:
        res.verify_ok = True
        res.stage = ""
        log.info(
            "[%s] verification OK: decrypted %s, integrity and PGDMP header valid (%.1fs)",
            conn["name"],
            human_size(total),
            res.verify_seconds,
        )
        return True
    return False


def make_s3_client(aws: dict):
    import boto3  # imported lazily so a missing dependency is reported per-run

    return boto3.client(
        "s3",
        aws_access_key_id=aws["access_key_id"],
        aws_secret_access_key=aws["secret_access_key"],
        aws_session_token=aws["session_token"],
        region_name=aws["region"],
        endpoint_url=aws["endpoint_url"],
    )


def upload_dump(s3, aws: dict, conn: dict, path: Path, res: Result):
    key = f"{aws['prefix']}{safe_name(conn['name'])}/{path.name}"
    res.stage = "s3 upload"
    start = time.monotonic()
    try:
        extra = {"ServerSideEncryption": aws["sse"]} if aws["sse"] else None
        s3.upload_file(str(path), aws["bucket"], key, ExtraArgs=extra)
        head = s3.head_object(Bucket=aws["bucket"], Key=key)
        if head["ContentLength"] != res.size:
            raise RuntimeError(
                f"size mismatch: local {res.size} vs S3 {head['ContentLength']}"
            )
    except Exception as exc:  # boto3 raises many exception types
        res.upload_seconds = time.monotonic() - start
        res.error = f"{type(exc).__name__}: {exc}"
        return
    res.upload_seconds = time.monotonic() - start
    res.upload_ok = True
    res.stage = ""
    res.s3_uri = f"s3://{aws['bucket']}/{key}"
    log.info("[%s] upload OK: %s (%.1fs)", conn["name"], res.s3_uri, res.upload_seconds)


def cleanup_old_files(settings: dict):
    days = settings["local_retention_days"]
    if days <= 0:
        return
    cutoff = time.time() - days * 86400
    removed = 0
    for f in settings["backup_dir"].glob("*.dump*"):
        try:
            if f.is_file() and f.stat().st_mtime < cutoff:
                f.unlink()
                removed += 1
        except OSError as exc:
            log.warning("Could not remove old file %s: %s", f, exc)
    log.info("Local retention (%d days): removed %d old dump file(s)", days, removed)


# --------------------------------------------------------------------------
# Email report
# --------------------------------------------------------------------------
def build_report(
    results, started, finished, settings, aws, pg_version, memlog, fatal=None
):
    ok = [r for r in results if r.dump_ok and r.upload_ok]
    bad = [r for r in results if not (r.dump_ok and r.upload_ok)]
    if fatal or (results and not ok):
        status = "FAILED"
    elif bad:
        status = "PARTIAL FAILURE"
    else:
        status = "SUCCESS"

    host = socket.gethostname()
    L = [f"Status:      {status}"]
    if results:
        L.append(f"Connections: {len(ok)} of {len(results)} backed up to S3")
    L += [
        f"Server:      {host}",
        f"Started:     {started:%Y-%m-%d %H:%M:%S} UTC",
        f"Finished:    {finished:%Y-%m-%d %H:%M:%S} UTC  ({(finished - started).total_seconds():.0f}s)",
    ]
    if aws:
        L.append(f"S3 target:   s3://{aws['bucket']}/{aws['prefix']}")
    if settings:
        du = (
            shutil.disk_usage(settings["backup_dir"])
            if settings["backup_dir"].exists()
            else None
        )
        L.append(
            f"Local dir:   {settings['backup_dir']}"
            + (f"  (free: {human_size(du.free)})" if du else "")
        )
        L.append(f"pg_dump:     {pg_version}")
        L.append(
            "Encryption:  GPG symmetric, AES-256 (files are *.dump.gpg; no plaintext dump kept on disk)"
        )
    if fatal:
        L += ["", "FATAL ERROR", "-----------", fatal]

    L += ["", f"SUCCESSFUL BACKUPS ({len(ok)})", "-" * 30]
    L += [
        f"  [OK] {r.name}  ({r.target})\n"
        f"       file: {Path(r.file).name}  size: {human_size(r.size)}\n"
        f"       {r.s3_uri}\n"
        f"       dump+encrypt {r.dump_seconds:.1f}s, "
        + (
            f"verified by test decryption {r.verify_seconds:.1f}s, "
            if r.verify_ok
            else "verification disabled, "
        )
        + f"upload {r.upload_seconds:.1f}s"
        for r in ok
    ] or ["  (none)"]

    L += ["", f"FAILED BACKUPS ({len(bad)})", "-" * 30]
    for r in bad:
        L.append(f"  [FAILED] {r.name}  ({r.target})")
        L.append(f"       failed at: {r.stage or 'unknown'}")
        if r.dump_ok:
            L.append(f"       dump exists locally (not in S3): {r.file}")
        L.append("       error: " + r.error.replace("\n", "\n              "))
    if not bad:
        L.append("  (none)")

    lines = memlog.lines
    omitted = max(0, len(lines) - MAX_EMAIL_LOG_LINES)
    L += ["", "RUN LOG", "-" * 30]
    if omitted:
        L.append(
            f"... {omitted} earlier line(s) omitted; see backup_dir/db-backup.log ..."
        )
    L += lines[-MAX_EMAIL_LOG_LINES:]
    return status, "\n".join(L) + "\n"


def send_email(smtp_cfg: dict, subject: str, body: str):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_cfg["from_address"]
    msg["To"] = ", ".join(smtp_cfg["to_address"])
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if smtp_cfg["security"] == "ssl":
        server = smtplib.SMTP_SSL(
            smtp_cfg["host"], smtp_cfg["port"], timeout=30, context=ctx
        )
    else:
        server = smtplib.SMTP(smtp_cfg["host"], smtp_cfg["port"], timeout=30)
    with server:
        if smtp_cfg["security"] == "starttls":
            server.starttls(context=ctx)
        server.login(smtp_cfg["username"], smtp_cfg["password"])
        server.send_message(msg, to_addrs=smtp_cfg["to_address"])


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main() -> int:
    os.umask(0o077)  # dumps readable by owner only
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, stream=sys.stderr)
    memlog = ListHandler()
    memlog.setFormatter(logging.Formatter(LOG_FORMAT))
    logging.getLogger().addHandler(memlog)

    lock_fh = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.error("Another backup run is already in progress; exiting.")
        return 4

    started = datetime.now(timezone.utc)
    log.info("Backup run started on %s", socket.gethostname())

    smtp_cfg = None
    try:
        smtp_cfg = load_smtp()
    except ConfigError as exc:
        log.error("SMTP config problem (no email will be sent): %s", exc)

    settings = aws = None
    results: list[Result] = []
    fatal = None
    pg_version = "n/a"

    try:
        connections = load_connections()
        settings = load_settings()
        aws = load_aws()
        gpg_version = check_gpg(settings["gpg_path"])
        settings["backup_dir"].mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            settings["backup_dir"] / "db-backup.log", maxBytes=5_000_000, backupCount=5
        )
        fh.setFormatter(logging.Formatter(LOG_FORMAT))
        logging.getLogger().addHandler(fh)
    except (ConfigError, OSError) as exc:
        fatal = f"Configuration error: {exc}"
        log.critical(fatal)

    if not fatal:
        pg_version = pg_dump_version(settings["pg_dump_path"])
        log.info(
            "Using %s and %s; %d connection(s) configured",
            pg_version,
            gpg_version,
            len(connections),
        )
        settings["gnupg_home"] = tempfile.mkdtemp(
            prefix="db-backup-gnupg-"
        )  # private (0700), per run

        s3, s3_error = None, None
        try:
            s3 = make_s3_client(aws)
        except Exception as exc:
            s3_error = f"Could not create S3 client: {type(exc).__name__}: {exc}"
            log.error(s3_error)

        for conn in connections:
            res = Result(name=conn["name"], target=describe_target(conn["uri"]))
            results.append(res)
            log.info("[%s] starting backup of %s", conn["name"], res.target)
            try:
                path = dump_database(conn, settings, res)
                if path is None:
                    log.error("[%s] dump FAILED: %s", conn["name"], res.error)
                    continue
                if settings["verify_after_encrypt"] and not verify_dump(
                    conn, settings, path, res
                ):
                    log.error("[%s] verification FAILED: %s", conn["name"], res.error)
                    path.unlink(
                        missing_ok=True
                    )  # never keep or upload a backup we cannot decrypt
                    res.dump_ok, res.file = False, ""
                    res.error += " (bad file deleted, nothing uploaded)"
                    continue
                if s3 is None:
                    res.stage, res.error = "s3 upload", s3_error
                    continue
                upload_dump(s3, aws, conn, path, res)
                if not res.upload_ok:
                    log.error("[%s] upload FAILED: %s", conn["name"], res.error)
            except Exception as exc:  # never let one connection stop the rest
                res.error = f"Unexpected error: {type(exc).__name__}: {exc}"
                log.exception("[%s] unexpected failure", conn["name"])

        cleanup_old_files(settings)
        try:  # stop any gpg-agent that was auto-started for this run
            subprocess.run(
                ["gpgconf", "--kill", "all"],
                env={**os.environ, "GNUPGHOME": settings["gnupg_home"]},
                capture_output=True,
                check=False,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.rmtree(settings["gnupg_home"], ignore_errors=True)

    finished = datetime.now(timezone.utc)
    ok_count = sum(1 for r in results if r.dump_ok and r.upload_ok)
    log.info(
        "Run finished: %d/%d connection(s) backed up to S3", ok_count, len(results)
    )

    status, body = build_report(
        results, started, finished, settings, aws, pg_version, memlog, fatal
    )
    exit_code = 2 if fatal else (0 if ok_count == len(results) else 1)

    if smtp_cfg:
        subject = f"[DB Backup] {status} - {socket.gethostname()} - {started:%Y-%m-%d}"
        try:
            send_email(smtp_cfg, subject, body)
            logging.getLogger().removeHandler(memlog)
            log.info("Report email sent to %s", ", ".join(smtp_cfg["to_address"]))
        except Exception as exc:
            log.error("Failed to send report email: %s: %s", type(exc).__name__, exc)
            exit_code = exit_code or 3
    else:
        exit_code = exit_code or 3

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
