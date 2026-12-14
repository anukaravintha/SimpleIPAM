#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# SimpleIPAM — Portable Linux Uninstaller (Final Production Build)
# Automatically detects custom --dir / --user from systemd unless overridden
#
# Usage:
#   sudo bash uninstall.sh [OPTIONS]
#
# Options:
#   --dir <PATH>         Installation directory (default: auto-detect or /opt/simpleipam)
#   --user <USERNAME>    Dedicated service user (default: auto-detect or simpleipam)
#   --service <NAME>     Systemd & PAM service name (default: simpleipam)
#   --purge              Delete SQLite database without creating a backup snapshot
#   -h, --help           Show this help message
# ==============================================================================

SERVICE_NAME="simpleipam"
APP_DIR="/opt/simpleipam"
APP_USER="simpleipam"
PURGE_DATA="0"
CUSTOM_DIR_SET="0"
CUSTOM_USER_SET="0"

print_usage() {
  sed -n '4,16p' "$0"
}

require_opt_arg() {
  local opt="$1"
  local val="${2:-}"
  if [[ -z "${val}" || "${val}" == -* ]]; then
    echo "Error: Option '${opt}' requires a non-empty value." >&2
    print_usage >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      require_opt_arg "$1" "${2:-}"
      APP_DIR="$2"
      CUSTOM_DIR_SET="1"
      shift 2
      ;;
    --user)
      require_opt_arg "$1" "${2:-}"
      APP_USER="$2"
      CUSTOM_USER_SET="1"
      shift 2
      ;;
    --service)
      require_opt_arg "$1" "${2:-}"
      SERVICE_NAME="$2"
      shift 2
      ;;
    --purge)
      PURGE_DATA="1"
      shift
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (use --help for usage)" >&2
      print_usage >&2
      exit 1
      ;;
  esac
done

SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: Please run this uninstaller as root or with sudo:" >&2
  echo "  sudo bash $0" >&2
  exit 1
fi

# Auto-detect custom WorkingDirectory and User from existing systemd unit file
if [[ -f "${SERVICE_FILE}" ]]; then
  if [[ "${CUSTOM_DIR_SET}" == "0" ]]; then
    DETECTED_DIR="$(grep -E '^WorkingDirectory=' "${SERVICE_FILE}" | cut -d'=' -f2- || true)"
    [[ -n "${DETECTED_DIR}" ]] && APP_DIR="${DETECTED_DIR}"
  fi
  if [[ "${CUSTOM_USER_SET}" == "0" ]]; then
    DETECTED_USER="$(grep -E '^User=' "${SERVICE_FILE}" | cut -d'=' -f2- || true)"
    [[ -n "${DETECTED_USER}" ]] && APP_USER="${DETECTED_USER}"
  fi
fi

echo ""
echo "======================================================================"
echo "  Uninstalling SimpleIPAM (${SERVICE_NAME})"
echo "  App Dir : ${APP_DIR}"
echo "  User    : ${APP_USER}"
echo "======================================================================"
echo ""

echo "[1/5] Stopping and disabling ${SERVICE_NAME}.service..."
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl disable --now "${SERVICE_NAME}.service" 2>/dev/null || true
fi
if id -u "${APP_USER}" >/dev/null 2>&1 && command -v pkill >/dev/null 2>&1; then
  pkill -u "${APP_USER}" -f "app.py" 2>/dev/null || true
  sleep 0.5
fi

echo "[2/5] Removing systemd unit and PAM policy..."
if [[ -f "${SERVICE_FILE}" ]]; then
  rm -f "${SERVICE_FILE}"
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed 2>/dev/null || true
  fi
fi
rm -f "/etc/pam.d/${SERVICE_NAME}"

echo "[3/5] Backing up database (unless --purge is passed) and removing ${APP_DIR}..."
BACKUP_FILE=""
if [[ -f "${APP_DIR}/simpleipam.db" && "${PURGE_DATA}" != "1" ]]; then
  BACKUP_FILE="/var/tmp/simpleipam-backup-$(date +%Y%m%d-%H%M%S).db"
  sqlite3 "${APP_DIR}/simpleipam.db" ".backup '${BACKUP_FILE}'" 2>/dev/null || cp "${APP_DIR}/simpleipam.db" "${BACKUP_FILE}"
  chmod 600 "${BACKUP_FILE}"
  echo "      Database snapshot saved to: ${BACKUP_FILE}"
fi

rm -rf "${APP_DIR}"

echo "[4/5] Removing dedicated service user (${APP_USER})..."
if id -u "${APP_USER}" >/dev/null 2>&1; then
  if command -v userdel >/dev/null 2>&1; then
    userdel "${APP_USER}" 2>/dev/null || true
  elif command -v deluser >/dev/null 2>&1; then
    deluser "${APP_USER}" 2>/dev/null || true
  fi
fi

echo "[5/5] Resetting Nmap file capabilities..."
NMAP_BIN="$(command -v nmap || true)"
SETCAP_BIN="$(command -v setcap || true)"
if [[ -n "${NMAP_BIN}" && -n "${SETCAP_BIN}" ]]; then
  "${SETCAP_BIN}" -r "${NMAP_BIN}" 2>/dev/null || true
fi

echo ""
echo "======================================================================"
echo "  SimpleIPAM has been cleanly uninstalled."
if [[ -n "${BACKUP_FILE}" && -f "${BACKUP_FILE}" ]]; then
  echo "  Backup DB : ${BACKUP_FILE}"
fi
echo "  (Pass --purge to skip saving a database backup.)"
echo "======================================================================"
echo ""