#!/usr/bin/env bash
# Uninstalls the weekly PostgreSQL -> S3 backup job installed by install.sh.
#
# By default it removes the cron job, the program and its virtualenv, and keeps your
# secrets and your local encrypted backups (you are asked about each).
#
# Usage: sudo ./uninstall.sh [options]
#   -y, --yes           don't ask questions; remove only cron job + program (keeps secrets and backups)
#       --purge-secrets also delete /etc/db-backup (INCLUDING the encryption password file)
#       --purge-backups also delete local encrypted dumps and logs from the backup directory
#   -h, --help          show this help
#
# NOT touched: system packages (python3, gnupg, postgresql-client, cron), and anything in S3.
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/db-backup}"
SECRETS_DIR="${SECRETS_DIR:-/etc/db-backup}"
CRON_FILE="${CRON_FILE:-/etc/cron.d/db-backup}"
CRON_LOG="${CRON_LOG:-/var/log/db-backup-cron.log}"
LOCK_FILE="${LOCK_FILE:-/tmp/db-backup.lock}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/db-backup}"

ASSUME_YES=0
PURGE_SECRETS=""   # "" = ask, 1 = yes, 0 = no
PURGE_BACKUPS=""

for arg in "$@"; do
    case "$arg" in
        -y|--yes)        ASSUME_YES=1 ;;
        --purge-secrets) PURGE_SECRETS=1 ;;
        --purge-backups) PURGE_BACKUPS=1 ;;
        -h|--help)       sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown option: $arg (try --help)" >&2; exit 1 ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)." >&2; exit 1; }

ask() {  # ask "question"  -> returns 0 only if the user answers yes (default: no)
    local reply
    read -r -p "$1 [y/N]: " reply || return 1
    [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]]
}

# Use the backup_dir configured in .settings.json if it can be read (before secrets may be removed).
if [[ -r "$SECRETS_DIR/.settings.json" ]] && command -v python3 >/dev/null 2>&1; then
    configured="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("backup_dir",""))' \
                  "$SECRETS_DIR/.settings.json" 2>/dev/null || true)"
    [[ -n "$configured" ]] && BACKUP_DIR="$configured"
fi
if [[ "$BACKUP_DIR" != /* || "$BACKUP_DIR" == "/" ]]; then
    echo "Refusing to use unsafe backup directory '$BACKUP_DIR'; backups will be left alone." >&2
    PURGE_BACKUPS=0
fi

echo "This will remove:"
echo "  - cron job:        $CRON_FILE"
echo "  - program + venv:  $INSTALL_DIR"
echo "  - cron log/lock:   $CRON_LOG, $LOCK_FILE"
echo "Kept unless you choose otherwise:"
echo "  - secrets:         $SECRETS_DIR"
echo "  - local backups:   $BACKUP_DIR"
echo
if [[ $ASSUME_YES -eq 0 ]]; then
    ask "Proceed with uninstall?" || { echo "Cancelled."; exit 0; }
fi

# db_backup.py holds an exclusive lock on $LOCK_FILE for the whole run; if we cannot take it, a backup is running.
if [[ -e "$LOCK_FILE" ]] && command -v flock >/dev/null 2>&1 && ! flock -n "$LOCK_FILE" true; then
    echo "A backup run is currently in progress. Wait for it to finish, then run this again." >&2
    exit 1
fi

# 1. Cron job first, so nothing starts while we remove files
if [[ -f "$CRON_FILE" ]]; then rm -f "$CRON_FILE"; echo "Removed cron job."; else echo "Cron job not found (already removed)."; fi

# 2. Program and virtualenv
if [[ -d "$INSTALL_DIR" ]]; then rm -rf -- "$INSTALL_DIR"; echo "Removed $INSTALL_DIR."; else echo "$INSTALL_DIR not found."; fi
rm -f -- "$CRON_LOG" "$LOCK_FILE"

# 3. Secrets (contain DB credentials, AWS keys, SMTP login and the dump encryption password)
if [[ -d "$SECRETS_DIR" ]]; then
    if [[ -z "$PURGE_SECRETS" ]]; then
        PURGE_SECRETS=0
        if [[ $ASSUME_YES -eq 0 ]]; then
            echo
            echo "WARNING: $SECRETS_DIR holds the encryption password. If it is the only copy, deleting it"
            echo "         makes every existing encrypted backup (local AND in S3) permanently undecryptable."
            ask "Delete $SECRETS_DIR?" && PURGE_SECRETS=1
        fi
    fi
    if [[ "$PURGE_SECRETS" == 1 ]]; then rm -rf -- "$SECRETS_DIR"; echo "Removed $SECRETS_DIR."
    else echo "Kept $SECRETS_DIR."; fi
fi

# 4. Local backups: only files this utility creates, never the whole directory blindly
if [[ -d "$BACKUP_DIR" ]]; then
    if [[ -z "$PURGE_BACKUPS" ]]; then
        PURGE_BACKUPS=0
        if [[ $ASSUME_YES -eq 0 ]]; then
            echo
            n="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name '*.dump.gpg' | wc -l)"
            ask "Delete the $n local encrypted dump(s) and log files in $BACKUP_DIR? (S3 copies are not affected)" \
                && PURGE_BACKUPS=1
        fi
    fi
    if [[ "$PURGE_BACKUPS" == 1 ]]; then
        find "$BACKUP_DIR" -maxdepth 1 -type f \
            \( -name '*.dump.gpg' -o -name '*.dump.gpg.partial' -o -name 'db-backup.log*' \) -delete
        rmdir "$BACKUP_DIR" 2>/dev/null && echo "Removed $BACKUP_DIR." \
            || echo "Removed dump/log files; $BACKUP_DIR kept because it still contains other files."
    else echo "Kept $BACKUP_DIR."; fi
fi

echo
echo "Uninstall complete. Not removed: system packages (python3, gnupg, postgresql-client, cron)"
echo "and any backups already uploaded to S3 - delete those in AWS if you no longer need them."
