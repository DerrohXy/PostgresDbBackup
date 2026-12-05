#!/usr/bin/env bash
# Installs the weekly PostgreSQL -> S3 backup job.
# Usage: sudo ./install.sh            (runs the job as root)
#        sudo RUN_USER=backup ./install.sh   (runs the job as another existing user)
set -euo pipefail

INSTALL_DIR=/opt/db-backup
SECRETS_DIR=/etc/db-backup
BACKUP_DIR=/var/backups/db-backup
CRON_FILE=/etc/cron.d/db-backup
RUN_USER="${RUN_USER:-root}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)." >&2; exit 1; }
[[ -f "$SRC_DIR/db_backup.py" ]] || { echo "db_backup.py not found next to install.sh" >&2; exit 1; }
id "$RUN_USER" >/dev/null 2>&1 || { echo "User '$RUN_USER' does not exist." >&2; exit 1; }

echo "==> Installing system packages"
if command -v apt-get >/dev/null; then
    apt-get update -y
    apt-get install -y python3 python3-venv python3-pip postgresql-client gnupg cron
    systemctl enable --now cron >/dev/null 2>&1 || true
elif command -v dnf >/dev/null; then
    dnf install -y python3 python3-pip postgresql gnupg2 cronie
    systemctl enable --now crond >/dev/null 2>&1 || true
elif command -v yum >/dev/null; then
    yum install -y python3 python3-pip postgresql gnupg2 cronie
    systemctl enable --now crond >/dev/null 2>&1 || true
else
    echo "Unsupported package manager. Install python3, pip, venv, pg_dump, gnupg and cron manually." >&2
    exit 1
fi

echo "==> Creating virtualenv and installing boto3"
mkdir -p "$INSTALL_DIR"
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip boto3
install -m 750 -o "$RUN_USER" "$SRC_DIR/db_backup.py" "$INSTALL_DIR/db_backup.py"

echo "==> Creating secrets directory $SECRETS_DIR"
mkdir -p "$SECRETS_DIR" "$BACKUP_DIR"
chown "$RUN_USER" "$SECRETS_DIR" "$BACKUP_DIR"
chmod 700 "$SECRETS_DIR" "$BACKUP_DIR"

write_example() {  # write_example <name> ; content on stdin
    cat > "$SECRETS_DIR/$1.example"
    chown "$RUN_USER" "$SECRETS_DIR/$1.example"
    chmod 600 "$SECRETS_DIR/$1.example"
}

write_example connections.json <<'EOF'
[
  {"name": "production-main", "uri": "postgresql://backup_user:s3cret@db1.internal:5432/app"},
  {"name": "analytics",       "uri": "postgresql://backup_user:p%40ss@db2.internal:5432/analytics?sslmode=require"}
]
EOF

write_example settings.json <<'EOF'
{
  "backup_dir": "/var/backups/db-backup",
  "encryption_password": "CHANGE-ME-use-a-long-random-passphrase",
  "pg_dump_timeout_seconds": 3600,
  "local_retention_days": 14
}
EOF

write_example aws.json <<'EOF'
{
  "access_key_id": "AKIAXXXXXXXXXXXXXXXX",
  "secret_access_key": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "region": "eu-west-1",
  "bucket": "my-company-db-backups",
  "prefix": "postgres"
}
EOF

write_example smtp.json <<'EOF'
{
  "host": "smtp.example.com",
  "port": 587,
  "security": "starttls",
  "username": "alerts@example.com",
  "password": "smtp-password",
  "from_address": "db-backup@example.com",
  "to_address": "tech-lead@example.com"
}
EOF

echo "==> Installing cron job ($CRON_FILE)"
cat > "$CRON_FILE" <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Every Friday at 00:00 (server local time)
0 0 * * 5 $RUN_USER $INSTALL_DIR/venv/bin/python $INSTALL_DIR/db_backup.py >> /var/log/db-backup-cron.log 2>&1
EOF
chmod 644 "$CRON_FILE"

cat <<EOF

Installed. Next steps:
  1. cd $SECRETS_DIR
  2. For each example, create the real hidden file and edit it:
       cp connections.json.example .connections.json
       cp settings.json.example    .settings.json
       cp aws.json.example         .aws.json
       cp smtp.json.example        .smtp.json
       chmod 600 .*.json && chown $RUN_USER .*.json
  3. Test: sudo -u $RUN_USER $INSTALL_DIR/venv/bin/python $INSTALL_DIR/db_backup.py
  4. Set a long random encryption_password in .settings.json (min 12 chars) and ALSO store it
     in a password manager that is NOT on this server: without it the backups cannot be restored.
     Restore: gpg -d <file>.dump.gpg | pg_restore -d <target_db>
  5. pg_dump: $(pg_dump --version 2>/dev/null || echo 'NOT FOUND')
     (its major version must be >= your PostgreSQL servers'; use the PGDG repo if older)
EOF
