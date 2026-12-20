#!/usr/bin/env bash
set -Eeuo pipefail

# SimpleIPAM modular project installer.
# Run from a checked-out/cloned project: sudo bash install.sh [options]

PORT="5050"
APP_DIR="/opt/simpleipam"
APP_USER="simpleipam"
SERVICE_NAME="simpleipam"
REQUIRE_SUDO="0"
OPEN_FIREWALL="0"

usage() {
  cat <<'USAGE'
SimpleIPAM installer

Usage: sudo bash install.sh [OPTIONS]

Options:
  --port PORT          HTTP listening port (default: 5050)
  --dir PATH           Installation directory (default: /opt/simpleipam)
  --user USERNAME      Dedicated service account (default: simpleipam)
  --service NAME       systemd and PAM service name (default: simpleipam)
  --require-sudo       Require sudo/wheel group membership for web login
  --open-firewall      Allow the TCP port in active ufw/firewalld
  -h, --help           Show this help

The installer deploys source files from this Git checkout. Database, logs and
secret key are stored separately under <PATH>/data and preserved on updates.
USAGE
}

step() {
  printf '\n[%s/7] %s\n' "$1" "$2"
}

require_value() {
  local option="$1" value="${2:-}"
  if [[ -z "$value" || "$value" == -* ]]; then
    echo "Error: ${option} requires a value." >&2
    usage >&2
    exit 2
  fi
}

while (($#)); do
  case "$1" in
    --port) require_value "$1" "${2:-}"; PORT="$2"; shift 2 ;;
    --dir) require_value "$1" "${2:-}"; APP_DIR="$2"; shift 2 ;;
    --user) require_value "$1" "${2:-}"; APP_USER="$2"; shift 2 ;;
    --service) require_value "$1" "${2:-}"; SERVICE_NAME="$2"; shift 2 ;;
    --require-sudo) REQUIRE_SUDO="1"; shift ;;
    --open-firewall) OPEN_FIREWALL="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! "$PORT" =~ ^[0-9]+$ ]] || ((PORT < 1 || PORT > 65535)); then
  echo "Error: --port must be between 1 and 65535." >&2; exit 2
fi
if [[ ! "$APP_DIR" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
  echo "Error: --dir must be an absolute path using letters, digits, underscore, dot, slash or hyphen." >&2; exit 2
fi
if [[ ! "$APP_USER" =~ ^[a-zA-Z0-9_.-]+$ || ! "$SERVICE_NAME" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
  echo "Error: --user and --service may contain only letters, digits, dot, underscore and hyphen." >&2; exit 2
fi
if ((EUID != 0)); then
  echo "Error: run as root, for example: sudo bash install.sh" >&2; exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="${SCRIPT_DIR}"
# The entry point may be the project-root wrapper or scripts/install.sh.
if [[ "$(basename -- "$SCRIPT_DIR")" == "scripts" ]]; then
  PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
fi
if [[ "$APP_DIR" == "$PROJECT_ROOT" ]]; then
  echo "Error: --dir cannot be the Git working tree itself. Use /opt/simpleipam or another separate path." >&2
  exit 2
fi
for required in app.py requirements.txt app/templates/login.html app/templates/index.html app/static/css/tailwind.min.css deploy/systemd/simpleipam.service.in; do
  if [[ ! -f "${PROJECT_ROOT}/${required}" ]]; then
    echo "Error: project file missing: ${required}" >&2; exit 1
  fi
done

SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
ENV_FILE="/etc/default/${SERVICE_NAME}"
PAM_FILE="/etc/pam.d/${SERVICE_NAME}"
PYTHON="$(command -v python3 || true)"
if [[ -z "$PYTHON" ]]; then echo "Error: python3 is required." >&2; exit 1; fi

printf '\n======================================================================\n'
printf '  SimpleIPAM — Production Installer\n'
printf '  Install Dir : %s\n' "$APP_DIR"
printf '  Service     : %s.service (user: %s)\n' "$SERVICE_NAME" "$APP_USER"
printf '  Listen Port : %s\n' "$PORT"
printf '======================================================================\n'

# Stop an existing instance before replacing code. Persistent data is retained.
if command -v systemctl >/dev/null 2>&1 && [[ -f "$SERVICE_FILE" ]]; then
  systemctl stop "${SERVICE_NAME}.service" || true
fi

step 1 "Installing system packages and preparing service account (${APP_USER})..."
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv python3-pip nmap sqlite3 iproute2 iputils-ping libpam0g libcap2-bin >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q python3 python3-pip nmap sqlite iproute iputils pam libcap >/dev/null
  dnf install -y -q python3-virtualenv >/dev/null 2>&1 || true
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm --needed python python-pip python-virtualenv nmap sqlite iproute2 iputils libcap pam >/dev/null
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install python3 python3-pip python3-virtualenv nmap sqlite3 iproute2 iputils pam libcap-progs >/dev/null
else
  echo "Error: supported package manager not found (apt, dnf, pacman, zypper)." >&2
  exit 1
fi

if ! getent group "$APP_USER" >/dev/null 2>&1; then
  groupadd --system "$APP_USER"
fi
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin || echo /bin/false)"
  useradd --system --gid "$APP_USER" --home-dir "$APP_DIR" --shell "$NOLOGIN" "$APP_USER"
fi

step 2 "Verifying Python runtime and preparing isolated WSGI environment..."
install -d -o "$APP_USER" -g "$APP_USER" -m 0750 "$APP_DIR" "$APP_DIR/data" "$APP_DIR/data/logs"
if [[ ! -x "$APP_DIR/venv/bin/python" ]]; then
  "$PYTHON" -m venv "$APP_DIR/venv"
fi
"$APP_DIR/venv/bin/python" -m pip install --upgrade pip -q
"$APP_DIR/venv/bin/python" -m pip install -r "$PROJECT_ROOT/requirements.txt" -q
"$APP_DIR/venv/bin/python" -c 'import flask, waitress' || {
  echo "Error: Flask/Waitress runtime verification failed." >&2
  exit 1
}
echo "      Runtime verified: Python + Flask + Waitress WSGI ($APP_DIR/venv/bin/python)"

step 3 "Configuring Linux PAM authentication policy (${PAM_FILE})..."
if [[ -f /etc/pam.d/common-auth && -f /etc/pam.d/common-account ]]; then
  cat > "$PAM_FILE" <<PAM
# SimpleIPAM local Linux PAM policy
@include common-auth
@include common-account
PAM
else
  cat > "$PAM_FILE" <<'PAM'
# SimpleIPAM local Linux PAM policy
auth    required pam_unix.so
account required pam_unix.so
PAM
fi
chmod 0644 "$PAM_FILE"
SUPPLEMENTARY_GROUPS=""
if getent group shadow >/dev/null 2>&1; then
  usermod -aG shadow "$APP_USER" 2>/dev/null || true
  SUPPLEMENTARY_GROUPS="SupplementaryGroups=shadow"
fi

step 4 "Installing SimpleIPAM Python backend (${APP_DIR}/app.py)..."
install -m 0644 "$PROJECT_ROOT/app.py" "$APP_DIR/app.py"

step 5 "Installing bundled UI stylesheets and JavaScript..."
rm -rf -- "$APP_DIR/app"
install -d -o "$APP_USER" -g "$APP_USER" -m 0755 \
  "$APP_DIR/app/static/css" "$APP_DIR/app/static/js" "$APP_DIR/app/templates"
cp -a "$PROJECT_ROOT/app/static/." "$APP_DIR/app/static/"

step 6 "Installing Linux PAM login and dashboard templates..."
cp -a "$PROJECT_ROOT/app/templates/." "$APP_DIR/app/templates/"
chmod 0644 "$APP_DIR/app.py"
chown -R "$APP_USER:$APP_USER" "$APP_DIR/app" "$APP_DIR/data"

# Migrate data from the previous single-installer layout, without overwriting
# an existing data/ copy. Existing installations are therefore upgrade-safe.
if [[ ! -f "$APP_DIR/data/simpleipam.db" && -f "$APP_DIR/simpleipam.db" ]]; then
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$APP_DIR/simpleipam.db" 'PRAGMA wal_checkpoint(TRUNCATE);' >/dev/null 2>&1 || true
  fi
  cp -a "$APP_DIR/simpleipam.db" "$APP_DIR/data/simpleipam.db"
  [[ ! -f "$APP_DIR/simpleipam.db-wal" ]] || cp -a "$APP_DIR/simpleipam.db-wal" "$APP_DIR/data/simpleipam.db-wal"
  [[ ! -f "$APP_DIR/simpleipam.db-shm" ]] || cp -a "$APP_DIR/simpleipam.db-shm" "$APP_DIR/data/simpleipam.db-shm"
fi
if [[ ! -f "$APP_DIR/data/.secret_key" && -f "$APP_DIR/.secret_key" ]]; then
  cp -a "$APP_DIR/.secret_key" "$APP_DIR/data/.secret_key"
fi
if [[ -d "$APP_DIR/logs" ]]; then
  cp -an "$APP_DIR/logs/." "$APP_DIR/data/logs/" 2>/dev/null || true
fi
chown -R "$APP_USER:$APP_USER" "$APP_DIR/data"

step 7 "Configuring permissions, systemd service (${SERVICE_NAME}.service) and starting SimpleIPAM..."
install -d -m 0755 /etc/default
cat > "$ENV_FILE" <<ENV
IPAM_PORT=${PORT}
IPAM_PAM_SERVICE=${SERVICE_NAME}
IPAM_REQUIRE_SUDO=${REQUIRE_SUDO}
IPAM_DATA_DIR=${APP_DIR}/data
ENV
chmod 0640 "$ENV_FILE"

sed \
  -e "s|@APP_USER@|${APP_USER}|g" \
  -e "s|@APP_DIR@|${APP_DIR}|g" \
  -e "s|@ENV_FILE@|${ENV_FILE}|g" \
  -e "s|@SUPPLEMENTARY_GROUPS@|${SUPPLEMENTARY_GROUPS}|g" \
  "$PROJECT_ROOT/deploy/systemd/simpleipam.service.in" > "$SERVICE_FILE"
chmod 0644 "$SERVICE_FILE"

NMAP_BIN="$(command -v nmap || true)"
SETCAP_BIN="$(command -v setcap || true)"
if [[ -n "$NMAP_BIN" && -n "$SETCAP_BIN" ]]; then
  "$SETCAP_BIN" -r "$NMAP_BIN" 2>/dev/null || true
fi

if [[ "$OPEN_FIREWALL" == "1" ]]; then
  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q 'Status: active'; then
    ufw allow "${PORT}/tcp"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${PORT}/tcp"
    firewall-cmd --reload
  else
    echo "Warning: no active ufw/firewalld instance found; open TCP ${PORT} manually."
  fi
fi

SERVICE_RUNNING="0"
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
  systemctl enable --now "${SERVICE_NAME}.service"
  if systemctl is-active --quiet "${SERVICE_NAME}.service"; then
    SERVICE_RUNNING="1"
    echo "      Service status: ACTIVE & RUNNING"
  else
    echo "Error: service failed to start. Recent logs:" >&2
    journalctl -u "${SERVICE_NAME}.service" -n 50 --no-pager >&2 || true
    exit 1
  fi
else
  echo "      Warning: systemd is not active; service files were installed but not started."
fi

LAN_IP=""
if command -v ip >/dev/null 2>&1; then
  LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}')"
fi
if [[ -z "$LAN_IP" ]] && command -v hostname >/dev/null 2>&1; then
  LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
[[ "$LAN_IP" == 127.* ]] && LAN_IP=""

printf '\n======================================================================\n'
if [[ "$SERVICE_RUNNING" == "1" ]]; then
  printf '  SimpleIPAM installed and running!\n'
else
  printf '  SimpleIPAM files installed (service not running)!\n'
fi
printf '  Local URL  : http://127.0.0.1:%s\n' "$PORT"
if [[ -n "$LAN_IP" ]]; then
  printf '  LAN URL    : http://%s:%s\n' "$LAN_IP" "$PORT"
else
  printf '  LAN URL    : Could not determine automatically\n'
fi
printf '  Login      : Any local Linux user account (UID >= 1000)\n'
printf '  Database   : %s/data/simpleipam.db\n' "$APP_DIR"
printf '  Logs       : %s/data/logs/simpleipam.log\n' "$APP_DIR"
printf '  Status Cmd : sudo systemctl status %s.service\n' "$SERVICE_NAME"
printf '  Logs Cmd   : sudo journalctl -u %s.service -f\n' "$SERVICE_NAME"
printf '======================================================================\n'
