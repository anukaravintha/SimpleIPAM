#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="/opt/simpleipam"
APP_USER="simpleipam"
SERVICE_NAME="simpleipam"
PURGE_DATA="0"

usage() {
  cat <<'USAGE'
Usage: sudo bash scripts/uninstall.sh [OPTIONS]

Options:
  --dir PATH       Installation directory (default: /opt/simpleipam)
  --user USER      Service account (default: simpleipam)
  --service NAME  systemd and PAM service name (default: simpleipam)
  --purge-data     Also delete database, logs and secret key under <PATH>/data
  -h, --help       Show help

By default, runtime data is preserved.
USAGE
}
while (($#)); do
  case "$1" in
    --dir) [[ -n "${2:-}" && "$2" != -* ]] || { usage >&2; exit 2; }; APP_DIR="$2"; shift 2 ;;
    --user) [[ -n "${2:-}" && "$2" != -* ]] || { usage >&2; exit 2; }; APP_USER="$2"; shift 2 ;;
    --service) [[ -n "${2:-}" && "$2" != -* ]] || { usage >&2; exit 2; }; SERVICE_NAME="$2"; shift 2 ;;
    --purge-data) PURGE_DATA="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
((EUID == 0)) || { echo "Run as root." >&2; exit 1; }
[[ "$APP_DIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo "--dir must be absolute and use letters, digits, underscore, dot, slash or hyphen." >&2; exit 2; }
[[ "$APP_USER" =~ ^[a-zA-Z0-9_.-]+$ && "$SERVICE_NAME" =~ ^[a-zA-Z0-9_.-]+$ ]] || { echo "Invalid --user or --service value." >&2; exit 2; }

systemctl disable --now "${SERVICE_NAME}.service" 2>/dev/null || true
rm -f "/etc/systemd/system/${SERVICE_NAME}.service" "/etc/default/${SERVICE_NAME}" "/etc/pam.d/${SERVICE_NAME}"
systemctl daemon-reload 2>/dev/null || true

rm -rf -- "$APP_DIR/app" "$APP_DIR/venv"
rm -f -- "$APP_DIR/app.py"
if [[ "$PURGE_DATA" == "1" ]]; then
  rm -rf -- "$APP_DIR/data"
fi

# The service account/group are intentionally retained; removing them can affect files
# owned by the account outside the installation directory.
if [[ "$PURGE_DATA" == "1" ]]; then
  echo "SimpleIPAM service removed; application files and runtime data deleted."
else
  echo "SimpleIPAM service removed; runtime data preserved at ${APP_DIR}/data."
fi
