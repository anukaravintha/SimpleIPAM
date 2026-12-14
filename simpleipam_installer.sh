#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# SimpleIPAM — Portable Linux Installer (Final Production Build)
# IPv4 Address Management, 15-Min Host Heartbeat & Multi-Protocol Discovery Engine
#
# Usage:
#   sudo bash install.sh [OPTIONS]
#
# Options:
#   --port <PORT>        Web UI TCP port (default: 5050)
#   --dir <PATH>         Installation directory (default: /opt/simpleipam)
#   --user <USERNAME>    Dedicated service user (default: simpleipam)
#   --service <NAME>     Systemd & PAM service name (default: simpleipam)
#   --sudo-only          Restrict login to sudo/wheel/admin users only
#   --open-firewall      Open TCP port in UFW / firewalld if active
#   -h, --help           Show this help message
# ==============================================================================

PORT="${IPAM_PORT:-5050}"
APP_DIR="${IPAM_DIR:-/opt/simpleipam}"
APP_USER="${IPAM_USER:-simpleipam}"
SERVICE_NAME="${IPAM_SERVICE:-simpleipam}"
REQUIRE_SUDO="${IPAM_REQUIRE_SUDO:-0}"
OPEN_FIREWALL="${IPAM_OPEN_FIREWALL:-0}"

print_usage() {
  sed -n '4,18p' "$0"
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
    --port)
      require_opt_arg "$1" "${2:-}"
      PORT="$2"
      shift 2
      ;;
    --dir)
      require_opt_arg "$1" "${2:-}"
      APP_DIR="$2"
      shift 2
      ;;
    --user)
      require_opt_arg "$1" "${2:-}"
      APP_USER="$2"
      shift 2
      ;;
    --service)
      require_opt_arg "$1" "${2:-}"
      SERVICE_NAME="$2"
      shift 2
      ;;
    --sudo-only)
      REQUIRE_SUDO="1"
      shift
      ;;
    --open-firewall)
      OPEN_FIREWALL="1"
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

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: Please run this installer as root or with sudo:" >&2
  echo "  sudo bash $0" >&2
  exit 1
fi

if ! [[ "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "Error: Invalid TCP port '${PORT}'. Must be between 1 and 65535." >&2
  exit 1
fi

SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
PAM_FILE="/etc/pam.d/${SERVICE_NAME}"

echo ""
echo "======================================================================"
echo "  SimpleIPAM Installer (Final Production Build)"
echo "  Target Host : $(hostname 2>/dev/null || echo localhost)"
echo "  Install Dir : ${APP_DIR}"
echo "  Listen Port : ${PORT}"
echo "  Service     : ${SERVICE_NAME}.service (user: ${APP_USER})"
echo "======================================================================"
echo ""

# ------------------------------------------------------------------------------
# 1. Detect Package Manager & Install Dependencies (Resilient to Repo Warnings)
# ------------------------------------------------------------------------------
echo "[1/7] Installing system packages (Python 3, Flask, Waitress, Nmap, iproute2)..."

install_packages() {
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || echo "      Warning: apt-get update reported a repository warning; continuing..."
    apt-get install -y -qq python3 python3-venv nmap iproute2 libcap2-bin sqlite3 || true
    apt-get install -y -qq python3-flask python3-waitress || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 nmap iproute libcap sqlite || true
    dnf install -y -q python3-flask python3-waitress || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 nmap iproute libcap sqlite || true
    yum install -y -q python3-flask python3-waitress || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -S --noconfirm --needed python nmap iproute2 libcap sqlite || true
    pacman -S --noconfirm --needed python-flask python-waitress || true
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install -y python3 nmap iproute2 libcap-progs sqlite3 || true
    zypper --non-interactive install -y python3-Flask python3-waitress || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 py3-pip nmap iproute2 libcap sqlite linux-pam shadow || true
    apk add --no-cache py3-flask py3-waitress || true
  else
    echo "      Warning: Unsupported package manager. Ensure python3, flask, waitress, nmap, and iproute2 are installed."
  fi
}

install_packages

# ------------------------------------------------------------------------------
# 2. Create Dedicated Service User & Directory Structure
# ------------------------------------------------------------------------------
echo "[2/7] Configuring service user (${APP_USER}) and directory (${APP_DIR})..."

NOLOGIN_BIN="$(command -v nologin || echo /usr/sbin/nologin)"
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell "${NOLOGIN_BIN}" "${APP_USER}"
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -D -H -s "${NOLOGIN_BIN}" "${APP_USER}"
  else
    echo "Error: Neither useradd nor adduser is available to create '${APP_USER}'." >&2
    exit 1
  fi
fi

HAS_SHADOW_GROUP="0"
if getent group shadow >/dev/null 2>&1; then
  HAS_SHADOW_GROUP="1"
  usermod -aG shadow "${APP_USER}" 2>/dev/null || true
fi

mkdir -p "${APP_DIR}/templates" "${APP_DIR}/logs"

# Verify Flask & Waitress WSGI server; provision isolated virtualenv if missing
PY_BIN="$(command -v python3 || true)"
if [[ -z "${PY_BIN}" ]]; then
  echo "Error: python3 is not installed and could not be installed automatically." >&2
  exit 1
fi

if ! "${PY_BIN}" -c "import flask, waitress" >/dev/null 2>&1; then
  echo "      Provisioning isolated Python virtualenv in ${APP_DIR}/.venv (Flask + Waitress WSGI)..."
  "${PY_BIN}" -m venv --system-site-packages "${APP_DIR}/.venv" 2>/dev/null || "${PY_BIN}" -m venv "${APP_DIR}/.venv"
  "${APP_DIR}/.venv/bin/pip" install --quiet --upgrade pip flask waitress || true
  if "${APP_DIR}/.venv/bin/python3" -c "import flask" >/dev/null 2>&1; then
    PY_BIN="${APP_DIR}/.venv/bin/python3"
  fi
fi

if ! "${PY_BIN}" -c "import flask" >/dev/null 2>&1; then
  echo "Error: Python Flask could not be installed. Install python3-flask or python3-pip and retry." >&2
  exit 1
fi

# Grant raw socket capabilities to Nmap so Light/Normal/Heavy scans work non-root
NMAP_BIN="$(command -v nmap || true)"
SETCAP_BIN="$(command -v setcap || true)"
if [[ -n "${NMAP_BIN}" && -n "${SETCAP_BIN}" ]]; then
  "${SETCAP_BIN}" cap_net_raw,cap_net_admin,cap_net_bind_service+eip "${NMAP_BIN}" 2>/dev/null || true
fi

# ------------------------------------------------------------------------------
# 3. Configure Linux PAM Policy for Web Login
# ------------------------------------------------------------------------------
echo "[3/7] Configuring Linux PAM policy (${PAM_FILE})..."

mkdir -p /etc/pam.d
if [[ -f /etc/pam.d/common-auth ]]; then
  cat << 'EOF' > "${PAM_FILE}"
# PAM configuration for SimpleIPAM web authentication
@include common-auth
@include common-account
EOF
elif [[ -f /etc/pam.d/system-auth ]]; then
  cat << 'EOF' > "${PAM_FILE}"
# PAM configuration for SimpleIPAM web authentication
auth       include      system-auth
account    include      system-auth
EOF
else
  cat << 'EOF' > "${PAM_FILE}"
# Fallback PAM configuration for SimpleIPAM web authentication
auth       required     pam_unix.so
account    required     pam_unix.so
EOF
fi
chmod 644 "${PAM_FILE}"

# ------------------------------------------------------------------------------
# 4. Write Flask Backend, Heartbeat Monitor & Multi-Protocol Scanner (app.py)
# ------------------------------------------------------------------------------
echo "[4/7] Writing hardened backend, heartbeat & scanner engine (${APP_DIR}/app.py)..."

cat << 'EOF' > "${APP_DIR}/app.py"
from contextlib import contextmanager
import ctypes
import ctypes.util
import grp
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import pwd
import secrets
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import wraps
from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "simpleipam.db")
SECRET_KEY_PATH = os.path.join(BASE_DIR, ".secret_key")
LOG_DIR = os.path.join(BASE_DIR, "logs")
LOG_FILE_PATH = os.path.join(LOG_DIR, "simpleipam.log")

os.makedirs(LOG_DIR, exist_ok=True)

PAM_SERVICE = os.environ.get("IPAM_PAM_SERVICE", "simpleipam")
REQUIRE_SUDO = os.environ.get("IPAM_REQUIRE_SUDO", "0") == "1"


# ==============================================================================
# ROTATING DIAGNOSTIC LOGGING (FILE + SQLITE RING BUFFER)
# ==============================================================================
logger = logging.getLogger("simpleipam")
logger.setLevel(logging.INFO)
logger.propagate = False
if not logger.handlers:
    _fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    _fh = RotatingFileHandler(LOG_FILE_PATH, maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8")
    _fh.setFormatter(_fmt)
    _sh = logging.StreamHandler()
    _sh.setFormatter(_fmt)
    logger.addHandler(_fh)
    logger.addHandler(_sh)


def record_app_log(level, component, message, details=""):
    """Write diagnostic events to rotating file log and SQLite app_logs table."""
    lvl = str(level or "INFO").upper()
    comp = str(component or "system").strip()
    msg = str(message or "").strip()
    det = str(details or "").strip()
    line = f"[{comp}] {msg}" + (f" | {det}" if det else "")

    if lvl == "ERROR":
        logger.error(line)
    elif lvl == "WARNING":
        logger.warning(line)
    else:
        logger.info(line)

    conn = None
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute(
            """
            INSERT INTO app_logs (created_at, level, component, message, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), lvl, comp, msg, det[:2000]),
        )
        conn.execute(
            "DELETE FROM app_logs WHERE id NOT IN (SELECT id FROM app_logs ORDER BY id DESC LIMIT 1000)"
        )
        conn.commit()
    except Exception:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def load_or_create_secret_key():
    if os.path.exists(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH, "r", encoding="utf-8") as f:
            val = f.read().strip()
            if val:
                return val
    key = secrets.token_hex(32)
    with open(SECRET_KEY_PATH, "w", encoding="utf-8") as f:
        f.write(key)
    os.chmod(SECRET_KEY_PATH, 0o600)
    return key


app = Flask(__name__)
app.secret_key = load_or_create_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


@app.errorhandler(Exception)
def handle_unhandled_exception(exc):
    if isinstance(exc, HTTPException):
        if request.path.startswith("/api/"):
            return jsonify({"error": exc.description}), exc.code
        return exc
    tb = traceback.format_exc()
    record_app_log("ERROR", "http", f"Unhandled exception on {request.method} {request.path}: {exc}", tb)
    if request.path.startswith("/api/"):
        return jsonify({"error": f"Internal server error: {exc}"}), 500
    return "Internal Server Error — check /opt/simpleipam/logs/simpleipam.log", 500


# Login rate limiter: ip -> list of failure timestamps
_login_attempts = {}
_login_lock = threading.Lock()

# Scanner state & thread synchronization
scan_lock = threading.Lock()
active_proc = None
cancel_requested = False
scan_state = {
    "running": False,
    "scan_seq": 0,
    "source": "",
    "task_id": None,
    "task_name": "",
    "cidr": "",
    "method": "normal",
    "stage": "Protocols: Idle",
    "progress": 0,
    "scope_label": "—",
    "found_label": "0 / 0",
    "started_ts": 0.0,
    "elapsed_sec": 0.0,
    "last_scan": None,
    "message": "Idle — Ready for On-Demand Scan or Scheduled Task execution",
    "logs": [
        "[READY] SimpleIPAM IPv4 multi-protocol discovery engine & 15-min heartbeat initialized."
    ],
}

# Periodic host reachability heartbeat state (probes ONLY detected/tracked IPv4 hosts)
heartbeat_lock = threading.Lock()
heartbeat_state = {
    "enabled": True,
    "interval_sec": 900,  # 15 minutes default
    "next_run_ts": time.time() + 900,
    "probing": False,
    "last_run": "Never",
}


def append_scan_log(msg):
    ts = datetime.now().strftime("%H:%M:%S")
    with scan_lock:
        scan_state["logs"].append(f"[{ts}] {msg}")
        if len(scan_state["logs"]) > 80:
            scan_state["logs"] = scan_state["logs"][-80:]


def get_system_banner():
    hostname = socket.gethostname()
    os_name = "Linux"
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    os_name = line.split("=", 1)[1].strip().strip('"')
                    break
    except Exception:
        pass
    return hostname, os_name


def get_uid_min():
    try:
        with open("/etc/login.defs", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == "UID_MIN" and parts[1].isdigit():
                    return int(parts[1])
    except Exception:
        pass
    return 1000


def parse_bool_strict(val, default=False):
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("1", "true", "yes", "on"):
            return True
        if s in ("0", "false", "no", "off", ""):
            return False
    return default


def parse_json_object():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def validate_ipv4_only(ip_raw):
    """Strictly accept IPv4 addresses and reject IPv6."""
    s = str(ip_raw or "").strip()
    if not s:
        raise ValueError("IPv4 address is required.")
    if ":" in s:
        raise ValueError("IPv6 addresses are excluded. Only IPv4 addresses are supported.")
    try:
        ip_obj = ipaddress.ip_address(s)
    except ValueError:
        raise ValueError(f"Invalid IPv4 address: '{s}'.")
    if ip_obj.version != 4:
        raise ValueError("IPv6 addresses are excluded. Only IPv4 addresses are supported.")
    return ip_obj


def parse_scan_target_spec(raw_target):
    """
    Parse an IPv4 scan target:
      - Single IPv4:  '192.168.1.25' -> ('192.168.1.25', '192.168.1.25', 1, 'single')
      - IPv4 Range:   '192.168.1.10-50' or '192.168.1.10-192.168.1.50'
      - IPv4 CIDR:    '192.168.1.0/24'
    """
    s = str(raw_target or "").strip()
    if not s:
        raise ValueError("Target IPv4 address, range, or CIDR subnet is required.")
    if ":" in s:
        raise ValueError("IPv6 targets are excluded. Only IPv4 targets are supported.")

    # Single IPv4 host
    if "/" not in s and "-" not in s:
        ip_obj = validate_ipv4_only(s)
        ip_str = str(ip_obj)
        return ip_str, ip_str, 1, "single"

    # IPv4 Range: start-end
    if "-" in s and "/" not in s:
        parts = [p.strip() for p in s.split("-", 1)]
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ValueError("Invalid IPv4 range format (use 192.168.1.10-50 or 192.168.1.10-192.168.1.50).")
        start_ip = validate_ipv4_only(parts[0])
        if parts[1].isdigit():
            last_oct = int(parts[1])
            if last_oct < 0 or last_oct > 255:
                raise ValueError("Range end octet must be between 0 and 255.")
            prefix = ".".join(str(start_ip).split(".")[:3])
            end_ip = validate_ipv4_only(f"{prefix}.{last_oct}")
        else:
            end_ip = validate_ipv4_only(parts[1])
        if int(end_ip) < int(start_ip):
            raise ValueError("Range end IP must be greater than or equal to start IP.")
        count = (int(end_ip) - int(start_ip)) + 1
        if count > 4096:
            raise ValueError("IP range too large (max 4096 addresses).")
        start_octs = str(start_ip).split(".")
        end_octs = str(end_ip).split(".")
        if start_octs[:3] == end_octs[:3]:
            nmap_spec = f"{'.'.join(start_octs[:3])}.{start_octs[3]}-{end_octs[3]}"
        else:
            nmap_spec = f"{start_ip}-{end_ip}"
        return f"{start_ip}-{end_ip}", nmap_spec, count, "range"

    # IPv4 CIDR Subnet
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        raise ValueError("Invalid IPv4 CIDR subnet (example: 192.168.1.0/24).")
    if net.version != 4:
        raise ValueError("IPv6 subnets are excluded. Only IPv4 subnets are supported.")
    if net.num_addresses > 4096:
        raise ValueError("Subnet too large (max /20 or 4096 addresses).")
    norm = str(net)
    usable = net.num_addresses if net.prefixlen >= 31 else max(1, net.num_addresses - 2)
    return norm, norm, usable, "subnet"


def ip_matches_target_spec(ip_str, target_spec):
    """Check if an IPv4 string falls within a parsed target spec."""
    try:
        ip_obj = validate_ipv4_only(ip_str)
    except ValueError:
        return False
    s = str(target_spec or "").strip()
    if "/" not in s and "-" not in s:
        return str(ip_obj) == s
    if "-" in s and "/" not in s:
        a, b = s.split("-", 1)
        return int(ipaddress.IPv4Address(a)) <= int(ip_obj) <= int(ipaddress.IPv4Address(b))
    try:
        return ip_obj in ipaddress.ip_network(s, strict=False)
    except ValueError:
        return False


def expand_target_ips(target_spec, max_hosts=1024):
    """Expand a target spec into concrete IPv4 strings for fallback ping sweeps."""
    s = str(target_spec or "").strip()
    if "/" not in s and "-" not in s:
        return [s]
    if "-" in s and "/" not in s:
        a, b = s.split("-", 1)
        start_n = int(ipaddress.IPv4Address(a))
        end_n = int(ipaddress.IPv4Address(b))
        return [str(ipaddress.IPv4Address(n)) for n in range(start_n, min(end_n + 1, start_n + max_hosts))]
    net = ipaddress.ip_network(s, strict=False)
    if net.num_addresses <= 2:
        return [str(ip) for ip in net]
    return [str(ip) for ip in list(net.hosts())[:max_hosts]]


# ==============================================================================
# LINUX PAM AUTHENTICATION
# ==============================================================================
class PamHandle(ctypes.Structure):
    _fields_ = [("handle", ctypes.c_void_p)]


class PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_char_p), ("resp_retcode", ctypes.c_int)]


CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(PamMessage)),
    ctypes.POINTER(ctypes.POINTER(PamResponse)),
    ctypes.c_void_p,
)


class PamConv(ctypes.Structure):
    _fields_ = [("conv", CONV_FUNC), ("appdata_ptr", ctypes.c_void_p)]


def pam_authenticate_ctypes(username, password, service=PAM_SERVICE):
    libpam_path = ctypes.util.find_library("pam") or "libpam.so.0"
    libc_path = ctypes.util.find_library("c") or "libc.so.6"
    libpam = ctypes.CDLL(libpam_path)
    libc = ctypes.CDLL(libc_path)

    libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
    libc.calloc.restype = ctypes.c_void_p
    libc.strdup.argtypes = [ctypes.c_char_p]
    libc.strdup.restype = ctypes.c_void_p

    libpam.pam_start.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(PamConv),
        ctypes.POINTER(PamHandle),
    ]
    libpam.pam_start.restype = ctypes.c_int

    libpam.pam_authenticate.argtypes = [PamHandle, ctypes.c_int]
    libpam.pam_authenticate.restype = ctypes.c_int

    libpam.pam_acct_mgmt.argtypes = [PamHandle, ctypes.c_int]
    libpam.pam_acct_mgmt.restype = ctypes.c_int

    libpam.pam_end.argtypes = [PamHandle, ctypes.c_int]
    libpam.pam_end.restype = ctypes.c_int

    pw_bytes = password.encode("utf-8")

    @CONV_FUNC
    def my_conv(n_messages, messages, p_response, app_data):
        addr = libc.calloc(n_messages, ctypes.sizeof(PamResponse))
        if not addr:
            return 1
        resp_array = ctypes.cast(addr, ctypes.POINTER(PamResponse))
        for i in range(n_messages):
            style = messages[i].contents.msg_style
            if style in (1, 2):
                dup_ptr = libc.strdup(pw_bytes)
                resp_array[i].resp = ctypes.cast(dup_ptr, ctypes.c_char_p)
                resp_array[i].resp_retcode = 0
        p_response[0] = resp_array
        return 0

    handle = PamHandle()
    conv = PamConv(my_conv, None)
    retval = libpam.pam_start(
        service.encode("utf-8"),
        username.encode("utf-8"),
        ctypes.byref(conv),
        ctypes.byref(handle),
    )
    if retval != 0:
        return False, f"pam_start failed (code {retval})"

    try:
        auth_rc = libpam.pam_authenticate(handle, 0)
        if auth_rc != 0:
            return False, "Invalid Linux username or password."
        acct_rc = libpam.pam_acct_mgmt(handle, 0)
        if acct_rc != 0:
            return False, "Account expired or disabled."
        return True, "Authenticated"
    finally:
        libpam.pam_end(handle, 0)


def verify_linux_user(username, password):
    username = (username or "").strip()
    if not username or not password:
        return False, "Username and password are required."

    try:
        pw_entry = pwd.getpwnam(username)
    except KeyError:
        return False, "Invalid Linux username or password."

    uid_min = get_uid_min()
    if pw_entry.pw_uid < uid_min:
        return False, f"System daemon accounts (UID < {uid_min}) are not allowed to log in."

    blocked_shells = ("/nologin", "/false")
    if any(pw_entry.pw_shell.endswith(s) for s in blocked_shells):
        return False, "This account does not have an interactive login shell."

    if REQUIRE_SUDO:
        admin_groups = {"sudo", "wheel", "admin"}
        user_groups = {g.gr_name for g in grp.getgrall() if username in g.gr_mem}
        try:
            primary_grp = grp.getgrgid(pw_entry.pw_gid).gr_name
            user_groups.add(primary_grp)
        except KeyError:
            pass
        if not (admin_groups & user_groups):
            return False, "Access restricted to sudo/wheel administrators."

    try:
        return pam_authenticate_ctypes(username, password, PAM_SERVICE)
    except Exception as exc:
        record_app_log("ERROR", "auth", f"PAM authentication exception for '{username}': {exc}")
        return False, f"PAM authentication error: {exc}"


def check_rate_limit(client_ip):
    now = time.time()
    with _login_lock:
        history = [t for t in _login_attempts.get(client_ip, []) if now - t < 60]
        _login_attempts[client_ip] = history
        return len(history) < 8


def record_login_failure(client_ip):
    with _login_lock:
        _login_attempts.setdefault(client_ip, []).append(time.time())


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login_page"))
        return fn(*args, **kwargs)

    return wrapper


# ==============================================================================
# SQLITE DATABASE (WAL MODE + DETERMINISTIC CONNECTION CLOSING + MIGRATIONS)
# ==============================================================================
@contextmanager
def get_db():
    """Context manager that commits, rolls back on error, and ALWAYS closes the SQLite handle."""
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=15000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                hostname TEXT DEFAULT '',
                mac_address TEXT DEFAULT '',
                vendor TEXT DEFAULT '',
                device_type TEXT DEFAULT 'VM',
                allocation_type TEXT DEFAULT 'Static',
                approved INTEGER DEFAULT 1,
                host_username TEXT DEFAULT '',
                host_password TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                services_json TEXT DEFAULT '[]',
                last_probed TEXT DEFAULT '',
                is_online INTEGER DEFAULT 0,
                last_seen TEXT DEFAULT ''
            )
            """
        )
        dev_cols = {row["name"] for row in conn.execute("PRAGMA table_info(devices)").fetchall()}
        if "approved" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN approved INTEGER DEFAULT 1")
        if "host_username" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN host_username TEXT DEFAULT ''")
        if "host_password" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN host_password TEXT DEFAULT ''")
        if "notes" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN notes TEXT DEFAULT ''")
        if "services_json" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN services_json TEXT DEFAULT '[]'")
        if "last_probed" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN last_probed TEXT DEFAULT ''")
        if "is_online" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN is_online INTEGER DEFAULT 0")
        if "last_seen" not in dev_cols:
            conn.execute("ALTER TABLE devices ADD COLUMN last_seen TEXT DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scheduled_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                cidr TEXT NOT NULL,
                method TEXT DEFAULT 'normal',
                interval_sec INTEGER DEFAULT 60,
                enabled INTEGER DEFAULT 1,
                last_run TEXT DEFAULT 'Never',
                next_run_ts REAL DEFAULT 0
            )
            """
        )
        task_cols = {row["name"] for row in conn.execute("PRAGMA table_info(scheduled_tasks)").fetchall()}
        if "method" not in task_cols:
            conn.execute("ALTER TABLE scheduled_tasks ADD COLUMN method TEXT DEFAULT 'normal'")
        if "interval_sec" not in task_cols:
            conn.execute("ALTER TABLE scheduled_tasks ADD COLUMN interval_sec INTEGER DEFAULT 60")
        if "enabled" not in task_cols:
            conn.execute("ALTER TABLE scheduled_tasks ADD COLUMN enabled INTEGER DEFAULT 1")
        if "last_run" not in task_cols:
            conn.execute("ALTER TABLE scheduled_tasks ADD COLUMN last_run TEXT DEFAULT 'Never'")
        if "next_run_ts" not in task_cols:
            conn.execute("ALTER TABLE scheduled_tasks ADD COLUMN next_run_ts REAL DEFAULT 0")

        now_ts = time.time()
        conn.execute(
            """
            UPDATE scheduled_tasks
            SET next_run_ts = ? + COALESCE(interval_sec, 60)
            WHERE enabled = 1 AND (next_run_ts IS NULL OR next_run_ts <= 0)
            """,
            (now_ts,),
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ignored_hosts (
                ip_address TEXT PRIMARY KEY,
                hostname TEXT DEFAULT '',
                mac_address TEXT DEFAULT '',
                ignored_at TEXT DEFAULT ''
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS app_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                level TEXT NOT NULL,
                component TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT DEFAULT ''
            )
            """
        )


def serialize_device_row(row):
    d = dict(row)
    try:
        d["services"] = json.loads(d.get("services_json") or "[]")
        if not isinstance(d["services"], list):
            d["services"] = []
    except Exception:
        d["services"] = []
    d.pop("services_json", None)
    return d


# ==============================================================================
# NMAP / NETWORK DISCOVERY & PROTOCOL/SERVICE FINGERPRINTING
# ==============================================================================
def nmap_has_raw_caps():
    if os.geteuid() == 0:
        return True
    nmap_path = shutil.which("nmap")
    getcap_path = shutil.which("getcap")
    if nmap_path and getcap_path:
        try:
            out = subprocess.check_output([getcap_path, nmap_path], text=True, stderr=subprocess.DEVNULL)
            if "cap_net_raw" in out:
                return True
        except Exception:
            pass
    return False


def is_nmap_privilege_error(stderr_text):
    err = (stderr_text or "").lower()
    return any(
        k in err
        for k in (
            "requires root privileges",
            "operation not permitted",
            "permission denied",
            "socket troubles",
            "dnet: failed to open device",
            "you requested a scan type which requires root",
        )
    )


def detect_default_subnet():
    try:
        route_out = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL)
        dev_name = ""
        for line in route_out.splitlines():
            parts = line.split()
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    dev_name = parts[idx + 1]
                    break
        cmd = ["ip", "-o", "-4", "addr", "show", "scope", "global"]
        if dev_name:
            cmd.extend(["dev", dev_name])
        addr_out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
        for line in addr_out.splitlines():
            parts = line.split()
            if "inet" in parts:
                cidr = parts[parts.index("inet") + 1]
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4 and not net.is_loopback:
                    return str(net)
    except Exception:
        pass

    try:
        out = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "scope", "global"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                cidr = parts[parts.index("inet") + 1]
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4 and not net.is_loopback:
                    return str(net)
    except Exception:
        pass
    return "192.168.1.0/24"


def resolve_hostname_fast(ip_str):
    try:
        socket.setdefaulttimeout(0.6)
        name, _, _ = socket.gethostbyaddr(ip_str)
        if name and name != ip_str:
            return name
    except Exception:
        pass
    if shutil.which("avahi-resolve-address"):
        try:
            out = subprocess.check_output(
                ["avahi-resolve-address", "-a", ip_str],
                text=True,
                timeout=0.8,
                stderr=subprocess.DEVNULL,
            ).strip()
            parts = out.split()
            if len(parts) >= 2:
                return parts[1].rstrip(".")
        except Exception:
            pass
    return ""


def get_local_arp_table():
    arp_map = {}
    try:
        out = subprocess.check_output(["ip", "-4", "neigh", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if "lladdr" in parts and len(parts) >= 5:
                ip = parts[0]
                if ":" in ip:
                    continue
                mac = parts[parts.index("lladdr") + 1].upper()
                arp_map[ip] = mac
    except Exception:
        pass
    return arp_map


def build_nmap_cmd(target_spec, method, force_unprivileged=False):
    privileged = (not force_unprivileged) and nmap_has_raw_caps()
    if privileged:
        if method == "light":
            return ["nmap", "-4", "--privileged", "-sn", "-PR", "-PE", "--max-retries", "1", "--host-timeout", "10s", "-oX", "-", target_spec]
        if method == "heavy":
            return [
                "nmap", "-4", "--privileged", "-sn",
                "-PR", "-PE", "-PP", "-PM",
                "-PS21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,8080",
                "-PA80,443,22",
                "-PU53,67,123,137,161,5353",
                "-PY", "-PO",
                "--host-timeout", "25s",
                "-oX", "-", target_spec,
            ]
        return ["nmap", "-4", "--privileged", "-sn", "-PR", "-PE", "-PS22,80,443,3389", "-PA80,443", "--host-timeout", "15s", "-oX", "-", target_spec]

    if method == "light":
        return ["nmap", "-4", "-sn", "-PS22,80,443", "--max-retries", "1", "--host-timeout", "10s", "-oX", "-", target_spec]
    if method == "heavy":
        return [
            "nmap", "-4", "-sn",
            "-PS21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,8080",
            "-PA80,443,22",
            "--host-timeout", "25s",
            "-oX", "-", target_spec,
        ]
    return ["nmap", "-4", "-sn", "-PS22,80,443,3389", "-PA80,443", "--host-timeout", "15s", "-oX", "-", target_spec]


def run_managed_nmap(cmd, timeout_sec, register_as_active=True):
    """Run nmap with guaranteed kill(), pipe cleanup, and timeout protection."""
    global active_proc
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if register_as_active:
        with scan_lock:
            active_proc = proc
    try:
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        raise RuntimeError(f"Nmap timed out after {timeout_sec}s and was terminated.")
    finally:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass
        if register_as_active:
            with scan_lock:
                if active_proc is proc:
                    active_proc = None


def parse_nmap_discovery_xml(xml_text):
    hosts = []
    if not xml_text or not xml_text.strip().startswith("<"):
        return hosts
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        reason = status.get("reason", "")
        ip_addr, mac_addr, vendor, hostname = "", "", "", ""
        for addr in host.findall("address"):
            atype = addr.get("addrtype")
            if atype == "ipv4":
                ip_addr = addr.get("addr", "")
            elif atype == "mac":
                mac_addr = (addr.get("addr") or "").upper()
                vendor = addr.get("vendor", "")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")
        if ip_addr and ":" not in ip_addr:
            hosts.append({
                "ip": ip_addr,
                "mac": mac_addr,
                "vendor": vendor,
                "hostname": hostname,
                "reason": reason,
            })
    return hosts


def parse_nmap_services_xml(xml_text):
    """Return dict: ip -> list of {port, proto, name, banner, state, custom}."""
    results = {}
    if not xml_text or not xml_text.strip().startswith("<"):
        return results
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        ip_addr = ""
        has_mac = False
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip_addr = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                has_mac = True
        if not ip_addr or ":" in ip_addr:
            continue

        status_el = host.find("status")
        reason = (status_el.get("reason", "") if status_el is not None else "").lower()

        svcs = []
        if has_mac or "arp" in reason:
            svcs.append({
                "port": 0,
                "proto": "ARP",
                "name": "ARP (L2 MAC)",
                "banner": "Layer-2 ARP Reply",
                "state": "open",
                "custom": False,
            })
        if any(k in reason for k in ("echo", "timestamp", "netmask", "icmp")) or (status_el is not None and status_el.get("state") == "up"):
            svcs.append({
                "port": 0,
                "proto": "ICMP",
                "name": "PING (ICMP Echo)",
                "banner": f"Host Up ({reason or 'ICMP/Probe reply'})",
                "state": "open",
                "custom": False,
            })

        ports_el = host.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                st = p.find("state")
                state_val = st.get("state", "") if st is not None else ""
                if state_val not in ("open", "open|filtered"):
                    continue
                port_num = int(p.get("portid", "0"))
                proto = (p.get("protocol") or "tcp").upper()
                svc_el = p.find("service")
                svc_name = (svc_el.get("name", "") if svc_el is not None else "").upper() or "CUSTOM"
                product = svc_el.get("product", "") if svc_el is not None else ""
                version = svc_el.get("version", "") if svc_el is not None else ""
                extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
                tunnel = svc_el.get("tunnel", "") if svc_el is not None else ""
                banner_parts = [x for x in [product, version, extrainfo] if x]
                if tunnel:
                    banner_parts.append(f"[{tunnel.upper()}]")
                banner = " ".join(banner_parts)
                is_custom = svc_name in ("UNKNOWN", "CUSTOM", "") or port_num >= 5000
                svcs.append({
                    "port": port_num,
                    "proto": proto,
                    "name": svc_name,
                    "banner": banner,
                    "state": state_val,
                    "custom": is_custom,
                })
        results[ip_addr] = svcs
    return results


def parse_custom_port_spec(spec_raw):
    """Sanitize user port specification like '22,80,443,5050,8000-8100,U:53'."""
    cleaned = []
    for token in str(spec_raw or "").split(","):
        tok = token.strip().upper()
        if not tok:
            continue
        prefix = ""
        rest = tok
        if tok.startswith(("T:", "U:")):
            prefix = tok[:2]
            rest = tok[2:]
        if "-" in rest:
            a, b = rest.split("-", 1)
            if a.isdigit() and b.isdigit():
                pa, pb = int(a), int(b)
                if 1 <= pa <= pb <= 65535:
                    cleaned.append(f"{prefix}{pa}-{pb}")
        elif rest.isdigit():
            p = int(rest)
            if 1 <= p <= 65535:
                cleaned.append(f"{prefix}{p}")
    return ",".join(cleaned)


def fingerprint_services_for_ips(ip_list, mode="normal", custom_ports="", honor_cancel=True):
    """Run Nmap service/version detection across Normal, Heavy (all 1-65535 TCP & UDP), or Custom ports."""
    if not ip_list or not shutil.which("nmap"):
        return {}

    privileged = nmap_has_raw_caps()
    all_services = {}

    if mode == "custom" and custom_ports:
        has_udp = "U:" in custom_ports.upper()
        has_tcp = any(not t.strip().upper().startswith("U:") for t in custom_ports.split(",") if t.strip())
        if privileged and has_udp and has_tcp:
            scan_flags = ["-sS", "-sU"]
        elif privileged and has_udp:
            scan_flags = ["-sU"]
        elif privileged:
            scan_flags = ["-sS"]
        else:
            scan_flags = ["-sT"]
        port_args = ["-p", custom_ports]
        timeout_sec = 180
        host_timeout = "45s"
        batch_size = 8
    elif mode == "heavy":
        if privileged:
            scan_flags = ["-sS", "-sU"]
            port_args = ["-p", "T:1-65535,U:1-65535"]
        else:
            scan_flags = ["-sT"]
            port_args = ["-p", "1-65535"]
        timeout_sec = 420
        host_timeout = "120s"
        batch_size = 4
    else:
        scan_flags = ["-sS"] if privileged else ["-sT"]
        port_args = ["--top-ports", "100"]
        timeout_sec = 120
        host_timeout = "25s"
        batch_size = 12

    priv_args = ["--privileged"] if privileged else []

    for i in range(0, len(ip_list), batch_size):
        if honor_cancel and cancel_requested:
            break
        batch = ip_list[i : i + batch_size]
        cmd = [
            "nmap", "-4", *priv_args, *scan_flags, "-sV",
            *port_args,
            "-T4", "--version-intensity", "4" if mode == "heavy" else "3",
            "--host-timeout", host_timeout,
            "-Pn", "-oX", "-", *batch,
        ]
        try:
            rc, stdout, stderr = run_managed_nmap(cmd, timeout_sec=timeout_sec, register_as_active=honor_cancel)
            if rc != 0 and privileged and not (honor_cancel and cancel_requested):
                fb_ports = ["-p", "1-65535"] if mode == "heavy" else (port_args if mode == "custom" else ["--top-ports", "100"])
                cmd_fb = [
                    "nmap", "-4", "-sT", "-sV",
                    *fb_ports,
                    "-T4", "--version-intensity", "3",
                    "--host-timeout", host_timeout,
                    "-Pn", "-oX", "-", *batch,
                ]
                rc, stdout, stderr = run_managed_nmap(cmd_fb, timeout_sec=timeout_sec, register_as_active=honor_cancel)
            if rc == 0 and stdout:
                all_services.update(parse_nmap_services_xml(stdout))
        except Exception as exc:
            append_scan_log(f"Service probe warning on batch: {exc}")
            record_app_log("WARNING", "scanner", f"Service probe warning on batch: {exc}")
    return all_services


def ping_sweep_fallback(target_spec):
    ips = expand_target_ips(target_spec, max_hosts=512)
    live = []

    def check_ip(ip_str):
        if cancel_requested:
            return None
        res = subprocess.run(
            ["ping", "-4", "-c", "1", "-W", "1", ip_str],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return ip_str if res.returncode == 0 else None

    with ThreadPoolExecutor(max_workers=32) as pool:
        for ip in pool.map(check_ip, ips):
            if ip:
                live.append(ip)

    arp_map = get_local_arp_table()
    return [
        {"ip": ip, "mac": arp_map.get(ip, ""), "vendor": "", "hostname": "", "reason": "icmp-ping"}
        for ip in live
    ]


def merge_service_lists(existing_svcs, new_svcs):
    """Preserve manual custom services while updating probed ones."""
    merged = {}
    for s in existing_svcs or []:
        if s.get("custom") and s.get("proto") == "CUSTOM":
            key = (int(s.get("port", 0)), str(s.get("proto", "")).upper(), str(s.get("name", "")))
            merged[key] = s
    for s in new_svcs or []:
        key = (int(s.get("port", 0)), str(s.get("proto", "")).upper(), str(s.get("name", "")))
        merged[key] = s
    return sorted(merged.values(), key=lambda x: (int(x.get("port", 0)), str(x.get("proto", ""))))


def run_network_scan(raw_target, method="normal", source="Quick Scan", task_id=None, task_name=""):
    global cancel_requested

    try:
        norm_target, nmap_spec, target_count, target_kind = parse_scan_target_spec(raw_target)
    except ValueError as exc:
        return False, str(exc)

    method = method if method in ("light", "normal", "heavy") else "normal"
    scope_txt = f"{target_count} {'Host' if target_count == 1 else 'IPs'}"

    with scan_lock:
        if scan_state["running"]:
            return False, "A network scan is already in progress."
        cancel_requested = False
        scan_state["running"] = True
        scan_state["source"] = source
        scan_state["task_id"] = task_id
        scan_state["task_name"] = task_name
        scan_state["cidr"] = norm_target
        scan_state["method"] = method
        scan_state["progress"] = 8
        scan_state["scope_label"] = scope_txt
        scan_state["found_label"] = "0 / 0"
        scan_state["started_ts"] = time.time()
        scan_state["elapsed_sec"] = 0.0
        scan_state["stage"] = f"Initializing {method.upper()} ({target_kind})..."
        scan_state["message"] = f"Running {source} ({method.upper()}) on {norm_target}..."

    append_scan_log(f"Started {source}: target={norm_target} ({scope_txt}) method={method.upper()}")
    record_app_log("INFO", "scanner", f"Started {source} on {norm_target} ({method.upper()}).")

    def worker():
        global cancel_requested
        try:
            with scan_lock:
                scan_state["progress"] = 22
                scan_state["stage"] = "Stage 1/3: ARP, ICMP & Multi-Protocol Host Discovery..."

            discovered = []
            if shutil.which("nmap"):
                cmd = build_nmap_cmd(nmap_spec, method, force_unprivileged=False)
                append_scan_log(f"Executing: {' '.join(cmd)}")
                rc, stdout, stderr = run_managed_nmap(cmd, timeout_sec=180, register_as_active=True)

                if cancel_requested:
                    raise RuntimeError("Scan stopped by user.")

                if rc != 0 and is_nmap_privilege_error(stderr):
                    append_scan_log("Raw socket privilege denied; retrying with TCP SYN/Connect fallback...")
                    cmd_fb = build_nmap_cmd(nmap_spec, method, force_unprivileged=True)
                    rc, stdout, stderr = run_managed_nmap(cmd_fb, timeout_sec=180, register_as_active=True)

                if rc == 0:
                    discovered = parse_nmap_discovery_xml(stdout)
                else:
                    err_line = (stderr or "nmap error").strip().splitlines()[-1]
                    append_scan_log(f"Nmap warning ({err_line}); using ICMP ping sweep fallback...")
                    discovered = ping_sweep_fallback(norm_target)
            else:
                append_scan_log("nmap binary not found; using concurrent ICMP ping sweep...")
                discovered = ping_sweep_fallback(norm_target)

            if cancel_requested:
                raise RuntimeError("Scan stopped by user.")

            arp_map = get_local_arp_table()
            for item in discovered:
                if not item["mac"] and item["ip"] in arp_map:
                    item["mac"] = arp_map[item["ip"]]

            with scan_lock:
                scan_state["progress"] = 52
                scan_state["found_label"] = f"{len(discovered)} live"
                scan_state["stage"] = f"Stage 2/3: Fingerprinting Services & Banners ({len(discovered)} live)..."

            live_ips = [item["ip"] for item in discovered]
            services_by_ip = {}
            if live_ips:
                if method in ("normal", "heavy"):
                    append_scan_log(
                        f"Probing {'ALL TCP & UDP (1-65535)' if method == 'heavy' else 'top TCP/UDP ports & protocols'} on {len(live_ips)} host(s)..."
                    )
                    services_by_ip = fingerprint_services_for_ips(live_ips, mode=method, honor_cancel=True)
                else:
                    for item in discovered:
                        svcs = []
                        if item.get("mac") or "arp" in item.get("reason", ""):
                            svcs.append({"port": 0, "proto": "ARP", "name": "ARP (L2 MAC)", "banner": "Layer-2 ARP Reply", "state": "open", "custom": False})
                        svcs.append({"port": 0, "proto": "ICMP", "name": "PING (ICMP Echo)", "banner": f"Reply ({item.get('reason') or 'ICMP'})", "state": "open", "custom": False})
                        services_by_ip[item["ip"]] = svcs

            if cancel_requested:
                raise RuntimeError("Scan stopped by user.")

            with scan_lock:
                scan_state["progress"] = 80
                scan_state["stage"] = "Stage 3/3: Resolving Hostnames & Syncing SQLite..."

            for item in discovered:
                if cancel_requested:
                    raise RuntimeError("Scan stopped by user.")
                if not item["hostname"]:
                    item["hostname"] = resolve_hostname_fast(item["ip"])

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            live_set = {item["ip"] for item in discovered}
            new_count = 0
            skipped_ignored = 0

            with get_db() as conn:
                ignored_set = {
                    r["ip_address"]
                    for r in conn.execute("SELECT ip_address FROM ignored_hosts").fetchall()
                }
                existing_rows = conn.execute("SELECT id, ip_address, hostname, mac_address, vendor, services_json FROM devices").fetchall()
                existing_by_ip = {r["ip_address"]: dict(r) for r in existing_rows}

                for item in discovered:
                    ip_str = item["ip"]
                    if ip_str not in existing_by_ip and ip_str in ignored_set:
                        skipped_ignored += 1
                        continue

                    probed_svcs = services_by_ip.get(ip_str, [])
                    if ip_str in existing_by_ip:
                        ex = existing_by_ip[ip_str]
                        try:
                            old_svcs = json.loads(ex.get("services_json") or "[]")
                        except Exception:
                            old_svcs = []
                        merged_svcs = merge_service_lists(old_svcs, probed_svcs) if probed_svcs else old_svcs
                        conn.execute(
                            """
                            UPDATE devices
                            SET is_online = 1,
                                last_seen = ?,
                                last_probed = CASE WHEN ? != '' THEN ? ELSE last_probed END,
                                services_json = ?,
                                hostname = CASE WHEN hostname = '' THEN ? ELSE hostname END,
                                mac_address = CASE WHEN mac_address = '' THEN ? ELSE mac_address END,
                                vendor = CASE WHEN vendor = '' THEN ? ELSE vendor END
                            WHERE ip_address = ?
                            """,
                            (
                                now_str,
                                now_str if probed_svcs else "",
                                now_str,
                                json.dumps(merged_svcs),
                                item["hostname"],
                                item["mac"],
                                item["vendor"],
                                ip_str,
                            ),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT INTO devices (
                                ip_address, hostname, mac_address, vendor,
                                device_type, allocation_type, approved,
                                services_json, last_probed, is_online, last_seen, notes
                            )
                            VALUES (?, ?, ?, ?, 'Unknown', 'Discovered', 0, ?, ?, 1, ?, ?)
                            """,
                            (
                                ip_str,
                                item["hostname"],
                                item["mac"],
                                item["vendor"],
                                json.dumps(probed_svcs),
                                now_str if probed_svcs else "",
                                now_str,
                                f"Auto-discovered via {source} ({method.upper()})",
                            ),
                        )
                        new_count += 1

                for ip_str, ex in existing_by_ip.items():
                    if ip_matches_target_spec(ip_str, norm_target) and ip_str not in live_set:
                        conn.execute("UPDATE devices SET is_online = 0 WHERE ip_address = ?", (ip_str,))

                if task_id is not None:
                    conn.execute("UPDATE scheduled_tasks SET last_run = ? WHERE id = ?", (now_str, task_id))

            msg = f"Completed {source} on {norm_target}: {len(discovered)} live ({new_count} new pending approval)."
            if skipped_ignored:
                msg += f" Skipped {skipped_ignored} ignored IP(s)."
            append_scan_log(msg)
            record_app_log("INFO", "scanner", msg)
            with scan_lock:
                elapsed = round(max(0.1, time.time() - scan_state["started_ts"]), 1)
                scan_state["running"] = False
                scan_state["scan_seq"] += 1
                scan_state["progress"] = 100
                scan_state["found_label"] = f"{len(discovered)} / {new_count} new"
                scan_state["elapsed_sec"] = elapsed
                scan_state["stage"] = "Protocols: Idle"
                scan_state["last_scan"] = now_str
                scan_state["message"] = msg
        except Exception as exc:
            err_msg = str(exc)
            was_cancelled = cancel_requested or ("stopped by user" in err_msg.lower())
            append_scan_log(f"{'Stopped' if was_cancelled else 'Error'}: {err_msg}")
            record_app_log("WARNING" if was_cancelled else "ERROR", "scanner", f"{source} on {norm_target}: {err_msg}")
            with scan_lock:
                elapsed = round(max(0.0, time.time() - scan_state["started_ts"]), 1)
                scan_state["running"] = False
                scan_state["scan_seq"] += 1
                scan_state["progress"] = 0
                scan_state["elapsed_sec"] = elapsed
                scan_state["stage"] = "Protocols: Idle"
                scan_state["message"] = err_msg if was_cancelled else f"Scan failed: {err_msg}"

    threading.Thread(target=worker, daemon=True).start()
    return True, f"Started {source} ({method.upper()}) on {norm_target}"


def probe_tracked_devices_reachability():
    """Probe ONLY existing IPv4 hosts in the database to refresh Online/Offline status."""
    with heartbeat_lock:
        if heartbeat_state["probing"]:
            return False, "Reachability check is already running."
        heartbeat_state["probing"] = True

    def worker():
        try:
            with get_db() as conn:
                rows = conn.execute("SELECT id, ip_address FROM devices").fetchall()
                targets = [r["ip_address"] for r in rows if ":" not in r["ip_address"]]

            if not targets:
                with heartbeat_lock:
                    heartbeat_state["last_run"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                return

            live_ips = set()
            probe_succeeded = False

            if shutil.which("nmap"):
                privileged = nmap_has_raw_caps()
                cmd = (
                    ["nmap", "-4", "--privileged", "-sn", "-PR", "-PE", "-PS22,80,443,3389", "--host-timeout", "10s", "-oX", "-", *targets]
                    if privileged
                    else ["nmap", "-4", "-sn", "-PS22,80,443,3389", "--host-timeout", "10s", "-oX", "-", *targets]
                )
                rc, stdout, stderr = run_managed_nmap(cmd, timeout_sec=90, register_as_active=False)
                if rc != 0 and privileged and is_nmap_privilege_error(stderr):
                    cmd_fb = ["nmap", "-4", "-sn", "-PS22,80,443,3389", "--host-timeout", "10s", "-oX", "-", *targets]
                    rc, stdout, stderr = run_managed_nmap(cmd_fb, timeout_sec=90, register_as_active=False)
                if rc == 0:
                    live_ips = {h["ip"] for h in parse_nmap_discovery_xml(stdout)}
                    probe_succeeded = True
                else:
                    record_app_log("WARNING", "heartbeat", f"Nmap heartbeat returned rc={rc}; falling back to ICMP ping.", (stderr or "")[:400])

            if not probe_succeeded:
                def check_one(ip_str):
                    res = subprocess.run(
                        ["ping", "-4", "-c", "1", "-W", "1", ip_str],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    return ip_str if res.returncode == 0 else None

                with ThreadPoolExecutor(max_workers=24) as pool:
                    for ip in pool.map(check_one, targets):
                        if ip:
                            live_ips.add(ip)
                probe_succeeded = True

            if probe_succeeded:
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with get_db() as conn:
                    for ip_str in targets:
                        if ip_str in live_ips:
                            conn.execute(
                                "UPDATE devices SET is_online = 1, last_seen = ? WHERE ip_address = ?",
                                (now_str, ip_str),
                            )
                        else:
                            conn.execute(
                                "UPDATE devices SET is_online = 0 WHERE ip_address = ?",
                                (ip_str,),
                            )
                with heartbeat_lock:
                    heartbeat_state["last_run"] = now_str
        except Exception as exc:
            record_app_log("ERROR", "heartbeat", f"Host reachability probe error: {exc}", traceback.format_exc())
        finally:
            with heartbeat_lock:
                heartbeat_state["probing"] = False
                heartbeat_state["next_run_ts"] = time.time() + heartbeat_state["interval_sec"]

    threading.Thread(target=worker, daemon=True).start()
    return True, "Probing tracked IPv4 hosts..."


def scheduler_worker():
    while True:
        time.sleep(2)
        try:
            with scan_lock:
                is_busy = scan_state["running"]
            if is_busy:
                continue
            now = time.time()
            due_task = None
            with get_db() as conn:
                due_task = conn.execute(
                    """
                    SELECT * FROM scheduled_tasks
                    WHERE enabled = 1 AND next_run_ts <= ?
                    ORDER BY next_run_ts ASC LIMIT 1
                    """,
                    (now,),
                ).fetchone()
                if due_task:
                    conn.execute(
                        "UPDATE scheduled_tasks SET next_run_ts = ? WHERE id = ?",
                        (now + max(5, int(due_task["interval_sec"])), due_task["id"]),
                    )
            if due_task:
                ok, err_msg = run_network_scan(
                    due_task["cidr"],
                    due_task["method"],
                    source=f"Task: {due_task['name']}",
                    task_id=due_task["id"],
                    task_name=due_task["name"],
                )
                if not ok:
                    record_app_log("WARNING", "scheduler", f"Scheduled task '{due_task['name']}' skipped: {err_msg}")
        except Exception as exc:
            record_app_log("ERROR", "scheduler", f"Scheduler loop exception: {exc}", traceback.format_exc())


def heartbeat_worker():
    while True:
        time.sleep(2)
        try:
            should_run = False
            with heartbeat_lock:
                if heartbeat_state["enabled"] and not heartbeat_state["probing"] and time.time() >= heartbeat_state["next_run_ts"]:
                    should_run = True
            if should_run:
                probe_tracked_devices_reachability()
        except Exception as exc:
            record_app_log("ERROR", "heartbeat", f"Heartbeat loop exception: {exc}", traceback.format_exc())


_workers_started = False
_workers_lock = threading.Lock()


def start_background_workers():
    global _workers_started
    with _workers_lock:
        if _workers_started:
            return
        _workers_started = True
        threading.Thread(target=scheduler_worker, daemon=True).start()
        threading.Thread(target=heartbeat_worker, daemon=True).start()


# ==============================================================================
# AUTH ROUTES
# ==============================================================================
@app.route("/login", methods=["GET", "POST"])
def login_page():
    if session.get("user"):
        return redirect(url_for("index"))

    hostname, os_name = get_system_banner()
    error = ""
    username_val = ""

    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"
        if not check_rate_limit(client_ip):
            error = "Too many failed login attempts. Please wait 60 seconds."
        else:
            username_val = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            ok, msg = verify_linux_user(username_val, password)
            if ok:
                session["user"] = username_val
                record_app_log("INFO", "auth", f"User '{username_val}' logged in from {client_ip}.")
                return redirect(url_for("index"))
            record_login_failure(client_ip)
            record_app_log("WARNING", "auth", f"Failed login attempt for '{username_val}' from {client_ip}: {msg}")
            error = msg

    return render_template(
        "login.html",
        error=error,
        username=username_val,
        hostname=hostname,
        os_name=os_name,
        require_sudo=REQUIRE_SUDO,
    )


@app.route("/logout", methods=["GET", "POST"])
def logout():
    user = session.pop("user", None)
    if user:
        record_app_log("INFO", "auth", f"User '{user}' logged out.")
    return redirect(url_for("login_page"))


# ==============================================================================
# HEALTH & DASHBOARD ROUTES
# ==============================================================================
@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({"status": "ok", "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})


@app.route("/")
@login_required
def index():
    hostname, os_name = get_system_banner()
    return render_template(
        "index.html",
        default_subnet=detect_default_subnet(),
        current_user=session.get("user"),
        hostname=hostname,
        os_name=os_name,
    )


@app.route("/api/devices", methods=["GET"])
@login_required
def list_devices():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM devices").fetchall()
    items = []
    for r in rows:
        d = serialize_device_row(r)
        if ":" in str(d.get("ip_address", "")):
            continue
        try:
            validate_ipv4_only(d["ip_address"])
            items.append(d)
        except ValueError:
            continue
    items.sort(key=lambda d: int(ipaddress.IPv4Address(d["ip_address"])))
    return jsonify(items)


@app.route("/api/devices", methods=["POST"])
@login_required
def create_device():
    data = parse_json_object()
    if data is None:
        return jsonify({"error": "Invalid JSON payload."}), 400
    try:
        ip_obj = validate_ipv4_only(data.get("ip_address"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    approved = 1 if parse_bool_strict(data.get("approved", True), default=True) else 0
    is_online = 1 if parse_bool_strict(data.get("is_online", 1), default=True) else 0
    services_json = json.dumps(data.get("services") if isinstance(data.get("services"), list) else [])

    try:
        with get_db() as conn:
            conn.execute("DELETE FROM ignored_hosts WHERE ip_address = ?", (str(ip_obj),))
            conn.execute(
                """
                INSERT INTO devices (
                    ip_address, hostname, mac_address, vendor,
                    device_type, allocation_type, approved,
                    host_username, host_password, notes, services_json, is_online, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(ip_obj),
                    (data.get("hostname") or "").strip(),
                    (data.get("mac_address") or "").strip().upper(),
                    (data.get("vendor") or "").strip(),
                    (data.get("device_type") or "VM").strip(),
                    (data.get("allocation_type") or "Static").strip(),
                    approved,
                    (data.get("host_username") or "").strip(),
                    (data.get("host_password") or ""),
                    (data.get("notes") or "").strip(),
                    services_json,
                    is_online,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
        record_app_log("INFO", "inventory", f"Created device {ip_obj} ({(data.get('hostname') or '').strip() or 'unnamed'}).")
        return jsonify({"status": "created"}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": f"IPv4 address {ip_obj} is already assigned."}), 409


@app.route("/api/devices/<int:device_id>", methods=["PUT"])
@login_required
def update_device(device_id):
    data = parse_json_object()
    if data is None:
        return jsonify({"error": "Invalid JSON payload."}), 400
    with get_db() as conn:
        existing = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Device not found."}), 404

        if list(data.keys()) == ["notes"]:
            conn.execute(
                "UPDATE devices SET notes = ? WHERE id = ?",
                ((data.get("notes") or "").strip(), device_id),
            )
            return jsonify({"status": "updated"})

        ip_raw = (data.get("ip_address") if "ip_address" in data else existing["ip_address"]) or existing["ip_address"]
        try:
            ip_obj = validate_ipv4_only(ip_raw)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        hostname_val = (data.get("hostname") if "hostname" in data else existing["hostname"]) or ""
        mac_val = (data.get("mac_address") if "mac_address" in data else existing["mac_address"]) or ""
        vendor_val = (data.get("vendor") if "vendor" in data else existing["vendor"]) or ""
        dtype_val = (data.get("device_type") if "device_type" in data else existing["device_type"]) or "VM"
        alloc_val = (data.get("allocation_type") if "allocation_type" in data else existing["allocation_type"]) or "Static"
        approved_val = (
            (1 if parse_bool_strict(data.get("approved"), default=bool(existing["approved"])) else 0)
            if "approved" in data
            else int(existing["approved"] or 0)
        )
        user_val = (data.get("host_username") if "host_username" in data else existing["host_username"]) or ""
        pass_val = (data.get("host_password") if "host_password" in data else existing["host_password"]) or ""
        notes_val = (data.get("notes") if "notes" in data else existing["notes"]) or ""

        try:
            if approved_val == 1:
                conn.execute("DELETE FROM ignored_hosts WHERE ip_address = ?", (str(ip_obj),))
            conn.execute(
                """
                UPDATE devices
                SET ip_address = ?, hostname = ?, mac_address = ?, vendor = ?,
                    device_type = ?, allocation_type = ?, approved = ?,
                    host_username = ?, host_password = ?, notes = ?
                WHERE id = ?
                """,
                (
                    str(ip_obj),
                    hostname_val.strip(),
                    mac_val.strip().upper(),
                    vendor_val.strip(),
                    dtype_val.strip(),
                    alloc_val.strip(),
                    approved_val,
                    user_val.strip(),
                    pass_val,
                    notes_val.strip(),
                    device_id,
                ),
            )
            record_app_log("INFO", "inventory", f"Updated device {ip_obj} (ID {device_id}, approved={approved_val}).")
            return jsonify({"status": "updated"})
        except sqlite3.IntegrityError:
            return jsonify({"error": f"IPv4 address {ip_obj} is already assigned to another entry."}), 409


@app.route("/api/devices/<int:device_id>/probe-services", methods=["POST"])
@login_required
def probe_device_services(device_id):
    data = parse_json_object() or {}
    mode = str(data.get("mode") or "normal").strip().lower()
    if mode not in ("normal", "heavy", "custom"):
        mode = "normal"
    custom_ports = parse_custom_port_spec(data.get("custom_ports", ""))

    with get_db() as conn:
        row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return jsonify({"error": "Device not found."}), 404
        ip_str = row["ip_address"]
        try:
            old_svcs = json.loads(row["services_json"] or "[]")
        except Exception:
            old_svcs = []

    if mode == "custom" and not custom_ports:
        return jsonify({"error": "Provide valid custom ports (e.g. 5050,8443,9000-9100,U:51820)."}), 400

    probed_map = fingerprint_services_for_ips([ip_str], mode=mode, custom_ports=custom_ports, honor_cancel=False)
    probed_svcs = probed_map.get(ip_str, [])
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    merged = merge_service_lists(old_svcs, probed_svcs) if probed_svcs else old_svcs

    with get_db() as conn:
        conn.execute(
            """
            UPDATE devices
            SET services_json = ?,
                last_probed = ?,
                is_online = CASE WHEN ? > 0 THEN 1 ELSE is_online END,
                last_seen = CASE WHEN ? > 0 THEN ? ELSE last_seen END
            WHERE id = ?
            """,
            (json.dumps(merged), now_str, len(probed_svcs), len(probed_svcs), now_str, device_id),
        )
    record_app_log("INFO", "scanner", f"Probed {ip_str} ({mode.upper()}): {len(merged)} protocol(s) recorded.")
    return jsonify({"status": "probed", "services": merged, "last_probed": now_str})


@app.route("/api/devices/<int:device_id>/services", methods=["POST"])
@login_required
def add_custom_service(device_id):
    data = parse_json_object()
    if data is None:
        return jsonify({"error": "Invalid JSON payload."}), 400
    proto = str(data.get("proto") or "TCP").strip().upper()
    if proto not in ("TCP", "UDP", "ICMP", "ARP", "SCTP", "CUSTOM"):
        proto = "CUSTOM"
    try:
        port = int(data.get("port", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "Port must be an integer between 0 and 65535."}), 400
    if port < 0 or port > 65535:
        return jsonify({"error": "Port must be between 0 and 65535."}), 400
    name = str(data.get("name") or "CUSTOM").strip().upper() or "CUSTOM"
    banner = str(data.get("banner") or "").strip()

    with get_db() as conn:
        row = conn.execute("SELECT services_json FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return jsonify({"error": "Device not found."}), 404
        try:
            svcs = json.loads(row["services_json"] or "[]")
        except Exception:
            svcs = []
        svcs.append({
            "port": port,
            "proto": proto,
            "name": name,
            "banner": banner or f"Custom {proto} entry",
            "state": "open",
            "custom": True,
        })
        conn.execute("UPDATE devices SET services_json = ? WHERE id = ?", (json.dumps(svcs), device_id))
    return jsonify({"status": "added", "services": svcs})


@app.route("/api/devices/<int:device_id>/services/<int:svc_idx>", methods=["DELETE"])
@login_required
def delete_custom_service(device_id, svc_idx):
    with get_db() as conn:
        row = conn.execute("SELECT services_json FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return jsonify({"error": "Device not found."}), 404
        try:
            svcs = json.loads(row["services_json"] or "[]")
        except Exception:
            svcs = []
        if 0 <= svc_idx < len(svcs):
            svcs.pop(svc_idx)
            conn.execute("UPDATE devices SET services_json = ? WHERE id = ?", (json.dumps(svcs), device_id))
    return jsonify({"status": "deleted", "services": svcs})


@app.route("/api/devices/approve-all", methods=["POST"])
@login_required
def approve_all_devices():
    with get_db() as conn:
        conn.execute(
            """
            UPDATE devices
            SET approved = 1,
                device_type = CASE WHEN device_type = 'Unknown' THEN 'VM' ELSE device_type END,
                allocation_type = CASE WHEN allocation_type = 'Discovered' THEN 'Static' ELSE allocation_type END
            WHERE approved = 0
            """
        )
    record_app_log("INFO", "inventory", "Approved all pending devices.")
    return jsonify({"status": "approved_all"})


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
@login_required
def delete_device(device_id):
    ignore = request.args.get("ignore", "0") == "1"
    with get_db() as conn:
        row = conn.execute("SELECT ip_address, hostname, mac_address FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return jsonify({"error": "Device not found."}), 404
        if ignore:
            conn.execute(
                """
                INSERT OR REPLACE INTO ignored_hosts (ip_address, hostname, mac_address, ignored_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    row["ip_address"],
                    row["hostname"] or "",
                    row["mac_address"] or "",
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
        conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
        record_app_log(
            "INFO",
            "inventory",
            f"Removed {row['ip_address']} from inventory" + (" and added to Ignored IPs." if ignore else "."),
        )
    return jsonify({"status": "deleted"})


@app.route("/api/ignored", methods=["GET"])
@login_required
def list_ignored_hosts():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM ignored_hosts ORDER BY ignored_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/ignored/<path:ip_addr>", methods=["DELETE"])
@login_required
def remove_ignored_host(ip_addr):
    try:
        ip_obj = validate_ipv4_only(ip_addr)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    with get_db() as conn:
        conn.execute("DELETE FROM ignored_hosts WHERE ip_address = ?", (str(ip_obj),))
    record_app_log("INFO", "inventory", f"Removed {ip_obj} from Ignored IPs list.")
    return jsonify({"status": "restored"})


@app.route("/api/heartbeat/status", methods=["GET"])
@login_required
def get_heartbeat_status():
    with heartbeat_lock:
        rem = max(0, int(heartbeat_state["next_run_ts"] - time.time())) if heartbeat_state["enabled"] else 0
        return jsonify({
            "enabled": heartbeat_state["enabled"],
            "interval_sec": heartbeat_state["interval_sec"],
            "remaining_sec": rem,
            "probing": heartbeat_state["probing"],
            "last_run": heartbeat_state["last_run"],
        })


@app.route("/api/heartbeat/config", methods=["POST"])
@login_required
def set_heartbeat_config():
    data = parse_json_object()
    if data is None:
        return jsonify({"error": "Invalid JSON payload."}), 400
    with heartbeat_lock:
        if "enabled" in data:
            heartbeat_state["enabled"] = parse_bool_strict(data["enabled"], default=True)
        if "interval_sec" in data:
            try:
                iv = int(data["interval_sec"])
            except (TypeError, ValueError):
                return jsonify({"error": "interval_sec must be an integer."}), 400
            if iv < 30 or iv > 86400:
                return jsonify({"error": "interval_sec must be between 30 and 86400 seconds."}), 400
            heartbeat_state["interval_sec"] = iv
        heartbeat_state["next_run_ts"] = time.time() + heartbeat_state["interval_sec"]
    return jsonify({"status": "updated"})


@app.route("/api/heartbeat/now", methods=["POST"])
@login_required
def trigger_heartbeat_now():
    ok, msg = probe_tracked_devices_reachability()
    return jsonify({"status": "started" if ok else "busy", "message": msg}), (202 if ok else 409)


@app.route("/api/scan", methods=["POST"])
@login_required
def trigger_scan():
    data = parse_json_object() or {}
    target = (data.get("cidr") or detect_default_subnet()).strip()
    method = (data.get("method") or "normal").strip()
    ok, msg = run_network_scan(target, method, source="Quick Scan")
    if not ok:
        return jsonify({"error": msg}), 409 if "progress" in msg else 400
    return jsonify({"status": "started", "message": msg}), 202


@app.route("/api/scan/stop", methods=["POST"])
@login_required
def stop_scan():
    global cancel_requested, active_proc
    with scan_lock:
        if not scan_state["running"]:
            return jsonify({"status": "idle", "message": "No active scan is currently running."}), 409
        cancel_requested = True
        scan_state["stage"] = "Stopping scan..."
        scan_state["message"] = "Stopping active discovery scan..."
        proc = active_proc

    if proc is not None:
        try:
            proc.terminate()
        except Exception:
            pass
    append_scan_log("Stop signal issued by user.")
    record_app_log("WARNING", "scanner", "Stop signal issued by user for active scan.")
    return jsonify({"status": "stopping", "message": "Stop signal sent to scanner."})


@app.route("/api/scan/clear-logs", methods=["POST"])
@login_required
def clear_scan_console():
    ts = datetime.now().strftime("%H:%M:%S")
    with scan_lock:
        scan_state["logs"] = [f"[{ts}] Console cleared — ready for scan output."]
    return jsonify({"status": "cleared"})


@app.route("/api/scan/status", methods=["GET"])
@login_required
def get_scan_status():
    with scan_lock:
        payload = dict(scan_state)
        if payload["running"] and payload["started_ts"] > 0:
            payload["elapsed_sec"] = round(max(0.0, time.time() - payload["started_ts"]), 1)
        return jsonify(payload)


@app.route("/api/tasks", methods=["GET"])
@login_required
def list_tasks():
    now = time.time()
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM scheduled_tasks ORDER BY id ASC").fetchall()
    tasks = []
    for r in rows:
        d = dict(r)
        next_ts = float(d.get("next_run_ts") or 0)
        d["remaining_sec"] = max(0, int(next_ts - now)) if d.get("enabled") else 0
        tasks.append(d)
    return jsonify(tasks)


@app.route("/api/tasks", methods=["POST"])
@login_required
def create_task():
    data = parse_json_object()
    if data is None:
        return jsonify({"error": "Invalid JSON payload."}), 400
    raw_target = (data.get("cidr") or "").strip()
    try:
        norm_target, _, _, _ = parse_scan_target_spec(raw_target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    method = data.get("method") if data.get("method") in ("light", "normal", "heavy") else "normal"
    try:
        interval_sec = int(data.get("interval_sec", 60))
    except (TypeError, ValueError):
        return jsonify({"error": "interval_sec must be an integer."}), 400
    if interval_sec < 5 or interval_sec > 86400:
        return jsonify({"error": "interval_sec must be between 5 and 86400 seconds."}), 400

    name = (data.get("name") or "").strip() or f"Scan {norm_target}"
    next_ts = time.time() + interval_sec
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO scheduled_tasks (name, cidr, method, interval_sec, enabled, last_run, next_run_ts)
            VALUES (?, ?, ?, ?, 1, 'Never', ?)
            """,
            (name, norm_target, method, interval_sec, next_ts),
        )
    record_app_log("INFO", "scheduler", f"Created scheduled task '{name}' ({norm_target}, {method.upper()}, every {interval_sec}s).")
    return jsonify({"status": "created"}), 201


@app.route("/api/tasks/<int:task_id>/toggle", methods=["POST"])
@login_required
def toggle_task(task_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scheduled_tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            return jsonify({"error": "Task not found."}), 404
        new_enabled = 0 if row["enabled"] else 1
        next_ts = (time.time() + row["interval_sec"]) if new_enabled else 0
        conn.execute("UPDATE scheduled_tasks SET enabled = ?, next_run_ts = ? WHERE id = ?", (new_enabled, next_ts, task_id))
    record_app_log("INFO", "scheduler", f"Task ID {task_id} {'enabled' if new_enabled else 'stopped'}.")
    return jsonify({"status": "toggled", "enabled": new_enabled})


@app.route("/api/tasks/<int:task_id>/restart", methods=["POST"])
@login_required
def restart_task(task_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scheduled_tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            return jsonify({"error": "Task not found."}), 404
        next_ts = time.time() + row["interval_sec"]
        conn.execute("UPDATE scheduled_tasks SET enabled = 1, next_run_ts = ? WHERE id = ?", (next_ts, task_id))
    ok, msg = run_network_scan(row["cidr"], row["method"], source=f"Task: {row['name']}", task_id=task_id, task_name=row["name"])
    if not ok:
        return jsonify({"error": msg}), 409 if "progress" in msg else 400
    return jsonify({"status": "restarted"})


@app.route("/api/tasks/<int:task_id>", methods=["DELETE"])
@login_required
def delete_task(task_id):
    with get_db() as conn:
        conn.execute("DELETE FROM scheduled_tasks WHERE id = ?", (task_id,))
    record_app_log("INFO", "scheduler", f"Deleted scheduled task ID {task_id}.")
    return jsonify({"status": "deleted"})


# ==============================================================================
# DIAGNOSTIC LOGS ENDPOINTS
# ==============================================================================
@app.route("/api/logs", methods=["GET"])
@login_required
def list_app_logs():
    level = (request.args.get("level") or "").strip().upper()
    with get_db() as conn:
        if level in ("INFO", "WARNING", "ERROR"):
            rows = conn.execute(
                "SELECT * FROM app_logs WHERE level = ? ORDER BY id DESC LIMIT 250",
                (level,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM app_logs ORDER BY id DESC LIMIT 250").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/logs/clear", methods=["POST"])
@login_required
def clear_app_logs():
    with get_db() as conn:
        conn.execute("DELETE FROM app_logs")
    record_app_log("INFO", "system", f"System logs cleared by user '{session.get('user')}'.")
    return jsonify({"status": "cleared"})


@app.route("/api/logs/download", methods=["GET"])
@login_required
def download_app_logs():
    if os.path.exists(LOG_FILE_PATH):
        with open(LOG_FILE_PATH, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    else:
        content = "No log file entries recorded yet.\n"
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=simpleipam.log"},
    )


init_db()
record_app_log("INFO", "system", f"SimpleIPAM backend initialized (DB: {DB_PATH}, Log: {LOG_FILE_PATH})")
start_background_workers()

if __name__ == "__main__":
    listen_port = int(os.environ.get("IPAM_PORT", "5050"))
    try:
        from waitress import serve

        record_app_log("INFO", "system", f"Starting Waitress production WSGI server on 0.0.0.0:{listen_port}")
        serve(
            app,
            host="0.0.0.0",
            port=listen_port,
            threads=8,
            channel_timeout=30,
            connection_limit=128,
            cleanup_interval=10,
        )
    except ImportError:
        from werkzeug.serving import WSGIRequestHandler, make_server

        class TimeoutRequestHandler(WSGIRequestHandler):
            timeout = 20

        record_app_log("WARNING", "system", f"Waitress unavailable; starting timeout-hardened Werkzeug WSGI server on 0.0.0.0:{listen_port}")
        srv = make_server("0.0.0.0", listen_port, app, threaded=True, request_handler=TimeoutRequestHandler)
        srv.daemon_threads = True
        srv.serve_forever()
EOF

# ------------------------------------------------------------------------------
# 5. Write Login & Main Web Templates (templates/login.html & templates/index.html)
# ------------------------------------------------------------------------------
echo "[5/7] Writing Web UI templates (${APP_DIR}/templates/)..."

cat << 'EOF' > "${APP_DIR}/templates/login.html"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SimpleIPAM — Sign In</title>
  <style>
    :root {
      --bg-main: #0b1120;
      --bg-panel: #131c31;
      --bg-subtle: #0e1628;
      --border: #293652;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #2563eb;
      --accent-hover: #3b82f6;
      --danger: #ef4444;
    }
    html[data-theme="light"] {
      --bg-main: #f1f5f9;
      --bg-panel: #ffffff;
      --bg-subtle: #f8fafc;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1rem;
      background: var(--bg-main);
      color: var(--text);
    }
    .card {
      width: 100%;
      max-width: 420px;
      background: var(--bg-panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.75rem;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }
    .top-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 10px; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 0.72rem;
      font-weight: 600;
      padding: 3px 10px;
      border-radius: 999px;
      background: rgba(37, 99, 235, 0.16);
      color: #60a5fa;
      border: 1px solid rgba(59, 130, 246, 0.35);
      margin-bottom: 8px;
    }
    h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
    p.sub { margin: 6px 0 18px; font-size: 0.85rem; color: var(--muted); line-height: 1.45; }
    .theme-btn {
      background: var(--bg-subtle);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 6px 10px;
      font-size: 0.75rem;
      font-weight: 600;
      cursor: pointer;
    }
    .error-box {
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid rgba(239, 68, 68, 0.45);
      color: #fca5a5;
      font-size: 0.8rem;
      padding: 10px 12px;
      border-radius: 10px;
      margin-bottom: 14px;
    }
    html[data-theme="light"] .error-box { color: #b91c1c; }
    label { display: block; font-size: 0.78rem; font-weight: 600; color: var(--muted); margin-bottom: 5px; }
    input {
      width: 100%;
      background: var(--bg-subtle);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 0.9rem;
      margin-bottom: 14px;
      outline: none;
    }
    input:focus { border-color: var(--accent-hover); }
    button.submit-btn {
      width: 100%;
      background: var(--accent);
      color: #fff;
      border: none;
      border-radius: 10px;
      padding: 11px 14px;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
    }
    button.submit-btn:hover { background: var(--accent-hover); }
    .footer-meta {
      margin-top: 16px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-size: 0.74rem;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      gap: 8px;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="top-row">
      <div>
        <div class="pill">Linux System PAM Authentication</div>
        <h1>SimpleIPAM</h1>
      </div>
      <button type="button" class="theme-btn" id="login-theme-btn" onclick="cycleTheme()">🌙 Dark</button>
    </div>
    <p class="sub">
      Sign in with your local Linux user credentials on <strong>{{ hostname }}</strong> ({{ os_name }}).
      {% if require_sudo %}<br><em>Administrator access restricted to sudo/wheel group members.</em>{% endif %}
    </p>

    {% if error %}
      <div class="error-box">{{ error }}</div>
    {% endif %}

    <form method="POST" action="/login">
      <label for="username">System Username</label>
      <input type="text" id="username" name="username" value="{{ username }}" autocomplete="username" required autofocus />

      <label for="password">System Password</label>
      <input type="password" id="password" name="password" autocomplete="current-password" required />

      <button type="submit" class="submit-btn">Sign In with System Account</button>
    </form>

    <div class="footer-meta">
      <span>PAM Verified (UID &ge; 1000)</span>
      <span>IPv4 Multi-Protocol IPAM</span>
    </div>
  </div>

  <script>
    const THEME_KEY = 'simpleipam_theme_mode';
    let mode = localStorage.getItem(THEME_KEY) || 'dark';
    function applyTheme(m) {
      mode = ['dark', 'light', 'auto'].includes(m) ? m : 'dark';
      localStorage.setItem(THEME_KEY, mode);
      const eff = mode === 'auto'
        ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
        : mode;
      document.documentElement.setAttribute('data-theme', eff);
      document.getElementById('login-theme-btn').textContent =
        mode === 'light' ? '☀️ Light' : (mode === 'auto' ? '🖥️ Auto' : '🌙 Dark');
    }
    function cycleTheme() {
      const order = ['dark', 'light', 'auto'];
      applyTheme(order[(order.indexOf(mode) + 1) % order.length]);
    }
    applyTheme(mode);
  </script>
</body>
</html>
EOF

cat << 'EOF' > "${APP_DIR}/templates/index.html"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SimpleIPAM — {{ hostname }}</title>
  <style>
    :root {
      --bg-main: #0b1120;
      --bg-panel: #131c31;
      --bg-header: #19243d;
      --bg-subtle: #0e1628;
      --bg-row-hover: rgba(59, 130, 246, 0.07);
      --border: #293652;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #2563eb;
      --accent-hover: #3b82f6;
      --success: #10b981;
      --warning: #f59e0b;
      --danger: #ef4444;
      --fuchsia: #d946ef;
      --sticky-left: 6px 0 12px -4px rgba(0, 0, 0, 0.45);
      --sticky-right: -6px 0 12px -4px rgba(0, 0, 0, 0.45);
    }
    html[data-theme="light"] {
      --bg-main: #f1f5f9;
      --bg-panel: #ffffff;
      --bg-header: #e2e8f0;
      --bg-subtle: #f8fafc;
      --bg-row-hover: rgba(59, 130, 246, 0.05);
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --sticky-left: 6px 0 12px -4px rgba(15, 23, 42, 0.12);
      --sticky-right: -6px 0 12px -4px rgba(15, 23, 42, 0.12);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg-main);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
      line-height: 1.45;
      overflow-x: hidden;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .container { max-width: 1520px; margin: 0 auto; padding: 16px; display: flex; flex-direction: column; gap: 16px; }
    .panel { background: var(--bg-panel); border: 1px solid var(--border); border-radius: 14px; box-shadow: 0 4px 20px rgba(0,0,0,0.18); }
    .panel-pad { padding: 16px 20px; }
    .hidden { display: none !important; }

    /* Header & User Menu */
    .hdr { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
    .hdr-title { display: flex; align-items: center; gap: 10px; }
    .hdr-bar { width: 8px; height: 24px; border-radius: 99px; background: linear-gradient(180deg, #3b82f6, #6366f1, #d946ef); }
    .hdr h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }
    .hdr-sub { font-size: 0.78rem; color: var(--muted); margin-top: 2px; }
    .hdr-right { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

    .pill-btn {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 6px 12px; border-radius: 999px; font-size: 0.76rem; font-weight: 600;
      border: 1px solid var(--border); background: var(--bg-subtle); color: var(--text); cursor: pointer;
    }
    .pill-emerald { background: rgba(16, 185, 129, 0.14); border-color: rgba(16, 185, 129, 0.38); color: #10b981; }
    .pill-blue { background: rgba(59, 130, 246, 0.14); border-color: rgba(59, 130, 246, 0.35); color: #60a5fa; }
    .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }

    .user-menu-wrap { position: relative; }
    .user-icon-btn {
      width: 36px; height: 36px; border-radius: 50%; border: 1px solid var(--border);
      background: var(--bg-subtle); color: var(--text); display: inline-flex; align-items: center; justify-content: center;
      cursor: pointer; position: relative;
    }
    .user-icon-btn:hover { border-color: var(--accent-hover); }
    .user-online-dot {
      position: absolute; bottom: 0; right: 0; width: 9px; height: 9px; border-radius: 50%;
      background: var(--success); border: 2px solid var(--bg-panel);
    }
    .user-dropdown {
      position: absolute; right: 0; top: 44px; width: 245px; z-index: 60;
      background: var(--bg-panel); border: 1px solid var(--border); border-radius: 14px;
      box-shadow: 0 18px 40px rgba(0,0,0,0.45); overflow: hidden; font-size: 0.8rem;
    }
    .user-dd-head { padding: 10px 14px; border-bottom: 1px solid var(--border); }
    .user-dd-item {
      width: 100%; background: transparent; border: none; color: var(--text);
      padding: 9px 14px; text-align: left; display: flex; justify-content: space-between; align-items: center;
      cursor: pointer; font-size: 0.8rem; font-weight: 500;
    }
    .user-dd-item:hover { background: var(--bg-row-hover); }
    .user-dd-danger { color: #f87171; border-top: 1px solid var(--border); font-weight: 600; }

    /* KPI Strip */
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
    .kpi-card {
      background: var(--bg-panel); border: 1px solid var(--border); border-radius: 14px;
      padding: 14px 18px; text-align: left; color: var(--text);
    }
    button.kpi-card { cursor: pointer; }
    button.kpi-card:hover { border-color: var(--accent-hover); }
    .kpi-label { font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
    .kpi-val-row { display: flex; justify-content: space-between; align-items: baseline; margin-top: 6px; }
    .kpi-val { font-size: 1.65rem; font-weight: 700; }

    /* Tabs */
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; }
    .tab-btn {
      padding: 9px 15px; border-radius: 10px; border: 1px solid var(--border);
      background: var(--bg-panel); color: var(--muted); font-weight: 600; font-size: 0.82rem;
      display: inline-flex; align-items: center; gap: 8px; cursor: pointer;
    }
    .tab-btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .tab-badge { padding: 1px 7px; border-radius: 999px; font-size: 0.72rem; background: rgba(255,255,255,0.16); }

    /* Buttons & Inputs */
    .btn {
      padding: 7px 13px; border-radius: 9px; border: 1px solid transparent;
      background: var(--accent); color: #fff; font-size: 0.78rem; font-weight: 600; cursor: pointer;
      display: inline-flex; align-items: center; justify-content: center; gap: 6px; white-space: nowrap;
    }
    .btn:hover:not(:disabled) { background: var(--accent-hover); }
    .btn:disabled { opacity: 0.45; cursor: not-allowed; }
    .btn-secondary { background: var(--bg-subtle); border-color: var(--border); color: var(--text); }
    .btn-secondary:hover:not(:disabled) { border-color: var(--accent-hover); background: var(--bg-subtle); }
    .btn-success { background: var(--success); color: #052e16; }
    .btn-indigo { background: #4f46e5; color: #fff; }
    .btn-indigo:hover:not(:disabled) { background: #6366f1; }
    .btn-danger { background: rgba(239, 68, 68, 0.14); border-color: rgba(239, 68, 68, 0.42); color: #f87171; }
    .btn-sm { padding: 4px 9px; font-size: 0.74rem; border-radius: 7px; }

    input[type="text"], input[type="number"], input[type="password"], select, textarea {
      background: var(--bg-subtle); color: var(--text); border: 1px solid var(--border);
      border-radius: 9px; padding: 7px 11px; font-size: 0.8rem; outline: none;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--accent-hover); }

    /* Toolbar */
    .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }
    .toolbar-left { display: flex; flex: 1; flex-wrap: wrap; gap: 8px; min-width: 240px; }
    .toolbar-left input { flex: 1; min-width: 210px; }
    .toolbar-right { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }

    /* Tables & Practical Scroll */
    .sec-head {
      background: var(--bg-header); padding: 11px 16px; border-bottom: 1px solid var(--border);
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px;
      cursor: pointer; user-select: none;
    }
    .scroll-bar-strip {
      background: var(--bg-subtle); padding: 5px 14px; border-bottom: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 0.72rem; color: var(--muted);
    }
    .scroll-track { width: 150px; height: 5px; background: var(--bg-header); border-radius: 99px; overflow: hidden; border: 1px solid var(--border); }
    .scroll-thumb { height: 100%; background: var(--accent-hover); transition: all 0.15s; }
    .table-wrap { overflow-x: auto; overflow-y: auto; max-height: 56vh; }
    .table-wrap.expanded { max-height: none; }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    thead th {
      position: sticky; top: 0; z-index: 20; background: var(--bg-header);
      padding: 10px 14px; font-size: 0.7rem; font-weight: 700; text-transform: uppercase;
      letter-spacing: 0.04em; color: var(--muted); border-bottom: 1px solid var(--border); white-space: nowrap;
    }
    tbody td { padding: 10px 14px; border-bottom: 1px solid var(--border); white-space: nowrap; font-size: 0.82rem; }
    tbody tr:hover td { background: var(--bg-row-hover); }
    .sticky-left { position: sticky; left: 0; z-index: 15; background: var(--bg-panel); box-shadow: var(--sticky-left); }
    .sticky-right { position: sticky; right: 0; z-index: 15; background: var(--bg-panel); box-shadow: var(--sticky-right); text-align: right; }
    thead th.sticky-left, thead th.sticky-right { z-index: 25; background: var(--bg-header); }

    /* Badges */
    .badge { display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 600; border: 1px solid var(--border); }
    .b-online { background: rgba(16, 185, 129, 0.14); border-color: rgba(16, 185, 129, 0.38); color: #10b981; }
    .b-offline { background: var(--bg-subtle); color: var(--muted); }
    .b-approved { background: rgba(59, 130, 246, 0.14); border-color: rgba(59, 130, 246, 0.35); color: #60a5fa; }
    .b-pending { background: rgba(217, 70, 239, 0.18); border-color: rgba(217, 70, 239, 0.45); color: #e879f9; }
    .b-sky { background: rgba(14, 165, 233, 0.15); border-color: rgba(14, 165, 233, 0.38); color: #38bdf8; }
    .b-danger { background: rgba(239, 68, 68, 0.15); border-color: rgba(239, 68, 68, 0.4); color: #f87171; }
    .proto-pill {
      display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 7px;
      font-size: 0.74rem; font-weight: 600; background: rgba(14, 165, 233, 0.14);
      border: 1px solid rgba(14, 165, 233, 0.38); color: #38bdf8; cursor: pointer;
    }
    .proto-pill:hover { background: rgba(14, 165, 233, 0.24); }

    /* Subnet Map */
    .map-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(46px, 1fr)); gap: 6px; padding: 14px; }
    .ip-cell {
      border-radius: 7px; padding: 6px 2px; text-align: center; font-size: 0.74rem; cursor: pointer;
      border: 1px solid var(--border); background: var(--bg-subtle); color: var(--muted);
    }
    .ip-cell.online { background: rgba(16, 185, 129, 0.18); border-color: #10b981; color: #10b981; font-weight: 700; }
    .ip-cell.offline { background: rgba(245, 158, 11, 0.18); border-color: #f59e0b; color: #f59e0b; font-weight: 700; }
    .ip-cell.pending { background: rgba(217, 70, 239, 0.22); border: 2px dashed #e879f9; color: #e879f9; font-weight: 700; }
    .ip-cell.dimmed { opacity: 0.22; }

    /* Discovery Engine */
    .disc-header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
    .disc-radar-box {
      width: 40px; height: 40px; border-radius: 11px; background: rgba(59, 130, 246, 0.15);
      border: 1px solid rgba(59, 130, 246, 0.35); display: flex; align-items: center; justify-content: center;
      position: relative; flex-shrink: 0;
    }
    .disc-tele-row { display: flex; flex-wrap: wrap; gap: 8px; }
    .disc-tele-pill {
      background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 9px;
      padding: 6px 11px; font-size: 0.76rem;
    }
    .disc-progress-card {
      background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 11px; padding: 12px 14px;
    }
    .progress-outer { width: 100%; height: 9px; background: var(--bg-header); border-radius: 99px; overflow: hidden; border: 1px solid var(--border); margin-top: 6px; }
    .progress-inner { height: 100%; background: linear-gradient(90deg, #3b82f6, #6366f1, #d946ef); transition: width 0.25s; }
    .disc-config-grid { display: grid; grid-template-columns: 3fr 5fr 4fr; gap: 12px; align-items: end; }
    .disc-exec-grid { display: grid; grid-template-columns: 4fr 8fr; gap: 12px; }
    .disc-exec-card {
      background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 11px; padding: 11px 14px;
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px;
    }
    @media (max-width: 960px) {
      .disc-config-grid, .disc-exec-grid { grid-template-columns: 1fr; }
    }
    .chip-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 0.74rem; }
    .chip-btn {
      background: var(--bg-subtle); border: 1px solid var(--border); color: var(--text);
      border-radius: 6px; padding: 2px 8px; font-size: 0.72rem; cursor: pointer;
    }
    .chip-btn:hover { border-color: var(--accent-hover); }
    .terminal {
      background: #070b14; color: #cbd5e1; padding: 12px 14px; font-size: 0.75rem;
      max-height: 190px; overflow-y: auto; line-height: 1.5;
    }

    /* Modals & Banner */
    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(0, 0, 0, 0.72); z-index: 70;
      display: none; align-items: center; justify-content: center; padding: 14px;
    }
    .modal {
      width: 100%; max-width: 540px; max-height: 90vh; overflow-y: auto;
      background: var(--bg-panel); border: 1px solid var(--border); border-radius: 16px; padding: 20px;
      box-shadow: 0 24px 60px rgba(0,0,0,0.55);
    }
    .modal-lg { max-width: 820px; }
    .modal-sm { max-width: 410px; }
    .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 12px; }
    @media (max-width: 600px) { .form-grid { grid-template-columns: 1fr; } }
    .form-grid input, .form-grid select, textarea { width: 100%; }
    .modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border); }
    #banner {
      position: fixed; bottom: 18px; right: 18px; z-index: 90; padding: 10px 15px; border-radius: 10px;
      background: var(--bg-panel); border: 1px solid var(--border); font-size: 0.8rem; font-weight: 600;
      box-shadow: 0 10px 30px rgba(0,0,0,0.4); display: none;
    }
  </style>
</head>
<body>
  <div id="banner"></div>

  <div class="container">
    <!-- Top Header -->
    <header class="panel panel-pad hdr">
      <div>
        <div class="hdr-title">
          <span class="hdr-bar"></span>
          <h1>SimpleIPAM</h1>
          <span class="badge b-approved mono">IPv4 Multi-Protocol Edition</span>
        </div>
        <div class="hdr-sub">{{ hostname }} ({{ os_name }}) &middot; IPv4 Address Management, Host Heartbeat Monitoring &amp; Discovery Engine</div>
      </div>

      <div class="hdr-right">
        <button type="button" id="hdr-hb-pill" class="pill-btn pill-emerald" onclick="triggerHeartbeatNow()" title="Click to probe online status of tracked IPv4 hosts now">
          <span class="dot" style="background:#10b981"></span>
          <span>Heartbeat (15m): 15m 00s</span>
        </button>

        <button type="button" id="hdr-sched-pill" class="pill-btn pill-blue" onclick="switchTab('scanner')">
          <span class="dot" style="background:#3b82f6"></span>
          <span>Discovery Scheduler: 0 Active</span>
        </button>

        <!-- User Icon Dropdown Menu -->
        <div class="user-menu-wrap" id="user-menu-wrap">
          <button type="button" class="user-icon-btn" onclick="toggleUserMenu(event)" title="Account & Settings">
            <svg width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 6a3.75 3.75 0 11-7.5 0 3.75 3.75 0 017.5 0zM4.501 20.118a7.5 7.5 0 0114.998 0A17.933 17.933 0 0112 21.75c-2.676 0-5.216-.584-7.499-1.632z" />
            </svg>
            <span class="user-online-dot"></span>
          </button>

          <div id="user-dropdown" class="user-dropdown hidden">
            <div class="user-dd-head">
              <div style="font-size:0.7rem;color:var(--muted)">Signed in via Linux PAM</div>
              <div class="mono" style="font-weight:700;margin-top:2px;">{{ current_user }}</div>
            </div>
            <button type="button" class="user-dd-item" onclick="cycleTheme(event)">
              <span>Appearance</span>
              <span id="theme-dd-label" class="mono" style="font-size:0.72rem;">🌙 Dark</span>
            </button>
            <button type="button" class="user-dd-item" onclick="closeUserMenu(); openIgnoredModal();">
              <span>Ignored / Rejected IPs</span>
              <span id="ignored-dd-count" class="badge">0</span>
            </button>
            <button type="button" class="user-dd-item" onclick="closeUserMenu(); switchTab('logs');">
              <span>Diagnostic System Logs</span>
            </button>
            <a href="/logout" class="user-dd-item user-dd-danger" style="text-decoration:none;">
              <span>Logout</span>
              <span>→</span>
            </a>
          </div>
        </div>
      </div>
    </header>

    <!-- KPI Cards -->
    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Total Tracked IPv4</div>
        <div class="kpi-val-row">
          <span id="stat-total" class="kpi-val mono">0</span>
          <span style="font-size:0.74rem;color:var(--muted)">IPv4 Only</span>
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Online Reachable</div>
        <div class="kpi-val-row">
          <span id="stat-online" class="kpi-val mono" style="color:var(--success)">0</span>
          <span id="stat-hb-last" class="mono" style="font-size:0.72rem;color:var(--muted)">Last: Never</span>
        </div>
      </div>
      <button type="button" class="kpi-card" onclick="focusSection('approved')">
        <div class="kpi-label">Approved Inventory</div>
        <div class="kpi-val-row">
          <span id="stat-approved" class="kpi-val mono" style="color:#60a5fa">0</span>
          <span style="font-size:0.74rem;color:#60a5fa">View →</span>
        </div>
      </button>
      <button type="button" class="kpi-card" onclick="focusSection('unapproved')">
        <div class="kpi-label">Not Approved (Pending)</div>
        <div class="kpi-val-row">
          <span id="stat-pending" class="kpi-val mono" style="color:#e879f9">0</span>
          <span style="font-size:0.74rem;color:#e879f9">Review →</span>
        </div>
      </button>
    </section>

    <!-- Primary Tabs -->
    <nav class="tabs">
      <button type="button" id="tab-inventory" class="tab-btn active" onclick="switchTab('inventory')">
        <span>Device Inventory</span>
        <span id="badge-inv" class="tab-badge mono">0</span>
      </button>
      <button type="button" id="tab-map" class="tab-btn" onclick="switchTab('map')">
        <span>Subnet Map</span>
        <span id="badge-map" class="tab-badge mono">1 /24</span>
      </button>
      <button type="button" id="tab-scanner" class="tab-btn" onclick="switchTab('scanner')">
        <span>Discovery Engine</span>
        <span id="badge-scan" class="tab-badge mono">0</span>
      </button>
      <button type="button" id="tab-logs" class="tab-btn" onclick="switchTab('logs')">
        <span>System Logs</span>
        <span id="badge-logs" class="tab-badge mono">0</span>
      </button>
    </nav>

    <!-- =================================================================== -->
    <!-- TAB 1: DEVICE INVENTORY                                             -->
    <!-- =================================================================== -->
    <div id="panel-inventory" style="display:flex;flex-direction:column;gap:14px;">
      <!-- Host Heartbeat Bar -->
      <section class="panel panel-pad" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;">
        <div>
          <div style="font-weight:700;font-size:0.88rem;">Real-Time Host Reachability Heartbeat</div>
          <div style="font-size:0.76rem;color:var(--muted);">Probes tracked IPv4 hosts periodically to update Online/Offline status without modifying unapproved queues.</div>
        </div>
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;font-size:0.78rem;">
          <label style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;">
            <input type="checkbox" id="hb-enabled" checked onchange="saveHeartbeatConfig()" />
            <span>Enabled</span>
          </label>
          <select id="hb-interval" onchange="saveHeartbeatConfig()">
            <option value="900" selected>Every 15 min (Default)</option>
            <option value="300">Every 5 min</option>
            <option value="60">Every 1 min</option>
            <option value="1800">Every 30 min</option>
            <option value="3600">Every 1 hour</option>
          </select>
          <span id="hb-status-label" class="mono" style="color:var(--muted);">Next: 15m 00s &middot; Last: Never</span>
          <button type="button" id="hb-now-btn" class="btn btn-success btn-sm" onclick="triggerHeartbeatNow()">Check Online Now</button>
        </div>
      </section>

      <!-- Search, Filter & Device List Actions -->
      <section class="panel panel-pad toolbar">
        <div class="toolbar-left">
          <input type="text" id="inv-search" oninput="renderInventory()" placeholder="Filter by IPv4, hostname, MAC, vendor, protocol/port, or notes..." />
          <select id="inv-net-filter" onchange="renderInventory()">
            <option value="">All /24 Networks</option>
          </select>
          <select id="inv-type-filter" onchange="renderInventory()">
            <option value="">All Types</option>
            <option value="VM">VM</option>
            <option value="Container">Container</option>
            <option value="Physical">Physical</option>
            <option value="Network">Network</option>
            <option value="Unknown">Unknown</option>
          </select>
          <select id="inv-status-filter" onchange="renderInventory()">
            <option value="">All Statuses</option>
            <option value="1">Online</option>
            <option value="0">Offline</option>
          </select>
          <select id="inv-height-mode" onchange="toggleTableHeight()">
            <option value="bounded" selected>Compact Scroll</option>
            <option value="expanded">Full Height</option>
          </select>
        </div>
        <div class="toolbar-right">
          <button type="button" class="btn btn-secondary" onclick="exportCSV()">Export CSV</button>
          <button type="button" class="btn" onclick="openDeviceModalById(0)">+ Add</button>
        </div>
      </section>

      <!-- Approved Devices Accordion -->
      <section class="panel" style="overflow:hidden;">
        <div class="sec-head" onclick="toggleAccordion('approved')">
          <div style="display:flex;align-items:center;gap:8px;">
            <span id="chev-approved" class="mono" style="color:#60a5fa;">▼</span>
            <strong style="font-size:0.88rem;">Approved Devices</strong>
            <span id="approved-count" class="badge b-approved mono">0</span>
          </div>
          <div style="display:flex;gap:6px;">
            <span id="approved-online-pill" class="badge b-online">0 Online</span>
            <span id="approved-offline-pill" class="badge b-offline">0 Offline</span>
          </div>
        </div>
        <div id="body-approved">
          <div class="scroll-bar-strip">
            <div style="display:flex;align-items:center;gap:8px;">
              <span id="scroll-pct-approved" class="mono">0%</span>
              <div class="scroll-track"><div id="scroll-thumb-approved" class="scroll-thumb" style="width:50%;"></div></div>
            </div>
            <span>(Shift+Wheel or use ← / → buttons to scroll wide columns)</span>
            <div style="display:flex;gap:4px;">
              <button type="button" class="btn btn-secondary btn-sm" onclick="scrollTable('approved', -260)">←</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="scrollTable('approved', 260)">→</button>
            </div>
          </div>
          <div id="wrap-approved" class="table-wrap" onscroll="updateScrollStrip('approved')">
            <table>
              <thead>
                <tr>
                  <th class="sticky-left">IPv4 Address</th>
                  <th>Hostname</th>
                  <th>Type</th>
                  <th>Allocation</th>
                  <th>MAC / Vendor</th>
                  <th>Protocols / Services</th>
                  <th>Host Credentials</th>
                  <th>Status</th>
                  <th>Last Seen</th>
                  <th>Notes</th>
                  <th class="sticky-right">Actions</th>
                </tr>
              </thead>
              <tbody id="approved-tbody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Not Approved Devices Accordion -->
      <section class="panel" style="overflow:hidden;border-color:rgba(217,70,239,0.45);">
        <div class="sec-head" onclick="toggleAccordion('unapproved')">
          <div style="display:flex;align-items:center;gap:8px;">
            <span id="chev-unapproved" class="mono" style="color:#e879f9;">▼</span>
            <strong style="font-size:0.88rem;">Not Approved (Pending Approval)</strong>
            <span id="unapproved-count" class="badge b-pending mono">0</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center;" onclick="event.stopPropagation()">
            <span id="unapproved-online-pill" class="badge b-online">0 Online</span>
            <button type="button" id="approve-all-inv-btn" class="btn btn-success btn-sm hidden" onclick="approveAllPending()">Approve All</button>
          </div>
        </div>
        <div id="body-unapproved">
          <div class="scroll-bar-strip">
            <div style="display:flex;align-items:center;gap:8px;">
              <span id="scroll-pct-unapproved" class="mono">0%</span>
              <div class="scroll-track"><div id="scroll-thumb-unapproved" class="scroll-thumb" style="width:50%;background:#d946ef;"></div></div>
            </div>
            <span>(Approve, Review, or Reject discovered hosts before moving to Approved Inventory)</span>
            <div style="display:flex;gap:4px;">
              <button type="button" class="btn btn-secondary btn-sm" onclick="scrollTable('unapproved', -260)">←</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="scrollTable('unapproved', 260)">→</button>
            </div>
          </div>
          <div id="wrap-unapproved" class="table-wrap" onscroll="updateScrollStrip('unapproved')">
            <table>
              <thead>
                <tr>
                  <th class="sticky-left">IPv4 Address</th>
                  <th>Hostname</th>
                  <th>Type</th>
                  <th>State</th>
                  <th>MAC / Vendor</th>
                  <th>Protocols / Services</th>
                  <th>Host Credentials</th>
                  <th>Status</th>
                  <th>Last Seen</th>
                  <th>Notes</th>
                  <th class="sticky-right">Actions</th>
                </tr>
              </thead>
              <tbody id="unapproved-tbody"></tbody>
            </table>
          </div>
        </div>
      </section>
    </div>

    <!-- =================================================================== -->
    <!-- TAB 2: SUBNET MAP                                                   -->
    <!-- =================================================================== -->
    <div id="panel-map" class="hidden" style="display:flex;flex-direction:column;gap:14px;">
      <section class="panel panel-pad toolbar">
        <div>
          <strong style="font-size:0.95rem;">IPv4 /24 Visual Subnet Allocation Map</strong>
          <div style="font-size:0.76rem;color:var(--muted);">Click free cells to assign IPs, online/offline cells to inspect protocols, or dashed cells to review &amp; approve.</div>
        </div>
        <div class="toolbar-right">
          <select id="map-filter" onchange="renderMap()">
            <option value="all">Highlight: All</option>
            <option value="online">Highlight: Online</option>
            <option value="offline">Highlight: Offline</option>
            <option value="pending">Highlight: Not Approved</option>
            <option value="free">Highlight: Free</option>
          </select>
          <input type="text" id="map-custom-cidr" value="{{ default_subnet }}" placeholder="10.20.30.0/24" class="mono" style="width:155px;" />
          <button type="button" class="btn" onclick="pinCustomSlash24()">Open /24</button>
          <button type="button" class="btn btn-secondary" onclick="expandAllMaps()">Expand All</button>
          <button type="button" class="btn btn-secondary" onclick="collapseAllMaps()">Collapse All</button>
        </div>
      </section>
      <div id="map-networks-list" style="display:flex;flex-direction:column;gap:12px;"></div>
    </div>

    <!-- =================================================================== -->
    <!-- TAB 3: DISCOVERY ENGINE (MATCHING INTERACTIVE DEMO)                 -->
    <!-- =================================================================== -->
    <div id="panel-scanner" class="hidden" style="display:flex;flex-direction:column;gap:16px;">
      <section class="panel" style="overflow:hidden;">
        <div class="panel-pad" style="display:flex;flex-direction:column;gap:14px;">
          <!-- Header & Telemetry -->
          <div class="disc-header">
            <div style="display:flex;align-items:flex-start;gap:12px;">
              <div class="disc-radar-box">
                <span class="dot" style="width:10px;height:10px;background:#3b82f6;"></span>
              </div>
              <div>
                <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;">
                  <strong style="font-size:1rem;">Discovery Engine</strong>
                  <span id="active-scan-badge" class="badge b-offline">
                    <span id="active-scan-dot" class="dot" style="background:#94a3b8;"></span>
                    <span id="active-scan-label">Idle</span>
                  </span>
                </div>
                <div id="scan-status-text" style="font-size:0.78rem;color:var(--muted);margin-top:3px;">Idle — Ready for On-Demand Scan or Scheduled Task execution</div>
              </div>
            </div>

            <div class="disc-tele-row mono">
              <div class="disc-tele-pill"><span style="color:var(--muted)">Scope:</span> <strong id="tele-scope">254 IPs</strong></div>
              <div class="disc-tele-pill"><span style="color:var(--muted)">Found:</span> <strong id="tele-found" style="color:var(--success)">0 / 0</strong></div>
              <div class="disc-tele-pill"><span style="color:var(--muted)">Elapsed:</span> <strong id="tele-elapsed">0.0s</strong></div>
            </div>
          </div>

          <!-- Progress Card -->
          <div class="disc-progress-card">
            <div style="display:flex;justify-content:space-between;align-items:center;font-size:0.76rem;" class="mono">
              <span id="scan-stage-text" style="color:var(--muted);">Protocols: Idle</span>
              <strong id="scan-pct-text" style="color:#60a5fa;">0%</strong>
            </div>
            <div class="progress-outer">
              <div id="scan-progress-bar" class="progress-inner" style="width:0%;"></div>
            </div>
          </div>

          <!-- 3-Column Target & Intensity Configuration -->
          <div class="disc-config-grid">
            <div>
              <label for="scan-target-mode" style="display:block;font-size:0.74rem;font-weight:600;color:var(--muted);margin-bottom:4px;">Target Mode</label>
              <select id="scan-target-mode" onchange="onTargetModeChange()" style="width:100%;padding:9px 11px;">
                <option value="auto" selected>Auto-Detect (Subnet / Range / Host)</option>
                <option value="subnet">CIDR Subnet (e.g. /24)</option>
                <option value="range">IP Range (start - end)</option>
                <option value="single">Single Host IP</option>
              </select>
            </div>

            <div>
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
                <label for="scan-target" style="font-size:0.74rem;font-weight:600;color:var(--muted);">Target Host, Subnet, or Range</label>
                <span id="scan-target-badge" class="badge b-sky mono">Subnet &middot; 254 IPs</span>
              </div>
              <input
                type="text"
                id="scan-target"
                value="{{ default_subnet }}"
                oninput="updateTargetPreview()"
                placeholder="192.168.1.0/24, 192.168.1.10-50, or 192.168.1.25"
                class="mono"
                style="width:100%;padding:9px 11px;"
              />
            </div>

            <div>
              <label for="scan-method" style="display:block;font-size:0.74rem;font-weight:600;color:var(--muted);margin-bottom:4px;">Scan Intensity</label>
              <select id="scan-method" onchange="updateMethodPreview()" style="width:100%;padding:9px 11px;">
                <option value="light">Light</option>
                <option value="normal" selected>Normal</option>
                <option value="heavy">Heavy</option>
              </select>
            </div>
          </div>

          <!-- Dual Execution Bar: On-Demand vs Recurring Schedule -->
          <div class="disc-exec-grid">
            <div class="disc-exec-card">
              <div>
                <div style="font-size:0.78rem;font-weight:700;">On-Demand Execution</div>
                <div style="font-size:0.72rem;color:var(--muted);">Run once right now</div>
              </div>
              <div style="display:flex;gap:8px;">
                <button type="button" id="scan-btn" class="btn" onclick="startQuickScan()">Scan Now</button>
                <button type="button" id="stop-scan-btn" class="btn btn-danger" onclick="stopScan()" disabled>Stop</button>
              </div>
            </div>

            <div class="disc-exec-card">
              <div>
                <div style="font-size:0.78rem;font-weight:700;">Recurring Schedule</div>
                <div style="font-size:0.72rem;color:var(--muted);">Uses target &amp; intensity above</div>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
                <input type="text" id="sched-name" placeholder="Task name (optional)" style="width:150px;" />
                <span style="font-size:0.74rem;color:var(--muted);">Every</span>
                <input type="number" id="sched-iv-val" min="5" max="86400" value="300" class="mono" style="width:74px;" />
                <select id="sched-iv-unit">
                  <option value="1" selected>sec</option>
                  <option value="60">min</option>
                  <option value="3600">hour</option>
                </select>
                <button type="button" class="btn btn-indigo" onclick="createTask()">+ Schedule Task</button>
              </div>
            </div>
          </div>

          <!-- Quick Example Chips & Visual Scan Intensity Breakdown -->
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;padding-top:4px;">
            <div class="chip-row" style="color:var(--muted);">
              <span>Quick Examples:</span>
              <button type="button" class="chip-btn mono" onclick="applyTargetPreset('192.168.1.0/24', 'subnet')">192.168.1.0/24</button>
              <button type="button" class="chip-btn mono" onclick="applyTargetPreset('192.168.1.10-50', 'range')">192.168.1.10-50</button>
              <button type="button" class="chip-btn mono" onclick="applyTargetPreset('192.168.1.20', 'single')">192.168.1.20 (Host)</button>
            </div>
            <div id="method-summary-chips" class="chip-row"></div>
          </div>
        </div>

        <!-- Integrated Scheduled Discovery Tasks Table -->
        <div style="border-top:1px solid var(--border);">
          <div class="sec-head" style="cursor:default;">
            <div style="display:flex;align-items:center;gap:8px;">
              <strong style="font-size:0.78rem;text-transform:uppercase;letter-spacing:0.04em;">Scheduled Discovery Tasks</strong>
              <span id="sched-count-pill" class="badge b-online">0 active</span>
            </div>
            <span style="font-size:0.74rem;color:var(--muted);">Automated recurring sweeps run in the background</span>
          </div>
          <div class="table-wrap" style="max-height:32vh;">
            <table>
              <thead>
                <tr>
                  <th>Task Name</th>
                  <th>Target (Subnet / Range / Host)</th>
                  <th>Scan Method</th>
                  <th>Interval</th>
                  <th>Task State / Next Run</th>
                  <th>Last Run</th>
                  <th style="text-align:right;">Task Controls</th>
                </tr>
              </thead>
              <tbody id="tasks-tbody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Live Discovery Console -->
      <section class="panel" style="overflow:hidden;">
        <div class="sec-head" style="cursor:default;">
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="dot" style="background:#10b981;"></span>
            <strong style="font-size:0.8rem;text-transform:uppercase;letter-spacing:0.04em;">Live Discovery Console</strong>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" onclick="clearScanConsole()">Clear Console</button>
        </div>
        <div id="scan-terminal" class="terminal mono"></div>
      </section>

      <!-- Auto-Discovered Hosts Pending Approval (Inside Discovery Engine) -->
      <section class="panel" style="overflow:hidden;">
        <div class="sec-head" style="cursor:default;">
          <div>
            <strong style="font-size:0.88rem;">Not Approved Hosts (Pending Review)</strong>
            <div style="font-size:0.74rem;color:var(--muted);font-weight:400;">Click the protocol pill on any host to inspect all detected protocols, ports &amp; services.</div>
          </div>
          <div style="display:flex;align-items:center;gap:8px;">
            <button type="button" id="disc-approve-all-btn" class="btn btn-success btn-sm hidden" onclick="approveAllPending()">Approve All</button>
            <span id="disc-pending-pill" class="badge b-pending">0 pending</span>
          </div>
        </div>
        <div class="table-wrap" style="max-height:38vh;">
          <table>
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Hostname</th>
                <th>MAC / Vendor</th>
                <th>Detected Protocols / Services</th>
                <th>Discovered At</th>
                <th style="text-align:right;">Approval Action</th>
              </tr>
            </thead>
            <tbody id="disc-pending-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>

    <!-- =================================================================== -->
    <!-- TAB 4: DIAGNOSTIC SYSTEM LOGS                                       -->
    <!-- =================================================================== -->
    <div id="panel-logs" class="hidden" style="display:flex;flex-direction:column;gap:14px;">
      <section class="panel panel-pad toolbar">
        <div>
          <strong style="font-size:0.95rem;">Diagnostic &amp; Audit System Logs</strong>
          <div style="font-size:0.76rem;color:var(--muted);">Rotating log file (<span class="mono">/opt/simpleipam/logs/simpleipam.log</span>) &amp; SQLite audit buffer.</div>
        </div>
        <div class="toolbar-right">
          <select id="logs-level-filter" onchange="loadLogs()">
            <option value="ALL" selected>All Levels</option>
            <option value="ERROR">Errors Only</option>
            <option value="WARNING">Warnings Only</option>
            <option value="INFO">Info Only</option>
          </select>
          <a href="/api/logs/download" class="btn btn-secondary" style="text-decoration:none;">Download Log File</a>
          <button type="button" class="btn btn-danger" onclick="clearLogs()">Clear Logs</button>
        </div>
      </section>

      <section class="panel" style="overflow:hidden;">
        <div class="table-wrap" style="max-height:55vh;">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Level</th>
                <th>Component</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody id="logs-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  </div>

  <!-- ===================================================================== -->
  <!-- MODAL 1: DETECTED PROTOCOLS & SERVICES INSPECTOR                      -->
  <!-- ===================================================================== -->
  <div id="svc-backdrop" class="modal-backdrop" onclick="if(event.target===this)closeSvcModal()">
    <div class="modal modal-lg">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
        <div>
          <h3 style="margin:0;">Detected Protocols, Ports &amp; Services</h3>
          <div id="svc-sub" class="mono" style="font-size:0.78rem;color:#60a5fa;margin-top:4px;"></div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="closeSvcModal()">✕</button>
      </div>
      <input type="hidden" id="svc-dev-id" />

      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-top:12px;padding:10px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:10px;">
        <span style="font-size:0.76rem;color:var(--muted);">Last Probed: <strong id="svc-last-probed" class="mono">—</strong></span>
        <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
          <select id="svc-probe-mode" onchange="document.getElementById('svc-custom-ports').classList.toggle('hidden', this.value !== 'custom')">
            <option value="normal" selected>Normal: ARP + ICMP + Top TCP/UDP Ports</option>
            <option value="heavy">Heavy: ALL TCP &amp; UDP (1–65535)</option>
            <option value="custom">Custom Port Range / List...</option>
          </select>
          <input type="text" id="svc-custom-ports" class="hidden mono" placeholder="e.g. 5050,8443,9000-9100,U:51820" style="width:210px;" />
          <button type="button" id="svc-probe-btn" class="btn btn-sm" onclick="probeSingleIp()">Probe Now</button>
        </div>
      </div>

      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;margin-top:10px;">
        <input type="text" id="svc-filter" oninput="renderSvcTable()" placeholder="Filter port, protocol, or banner..." style="flex:1;min-width:200px;" />
        <button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById('add-custom-svc-box').classList.toggle('hidden')">+ Add Custom</button>
      </div>

      <div id="add-custom-svc-box" class="hidden" style="margin-top:10px;padding:10px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:10px;display:flex;flex-wrap:wrap;gap:6px;">
        <select id="man-proto">
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="ICMP">ICMP</option>
          <option value="ARP">ARP</option>
          <option value="CUSTOM">CUSTOM</option>
        </select>
        <input type="number" id="man-port" min="0" max="65535" placeholder="Port (0 for ICMP/ARP)" class="mono" style="width:155px;" />
        <input type="text" id="man-name" placeholder="Service Name" style="width:150px;" />
        <input type="text" id="man-banner" placeholder="Details / Banner" style="flex:1;min-width:140px;" />
        <button type="button" class="btn btn-success btn-sm" onclick="saveCustomSvc()">Save</button>
      </div>

      <div class="table-wrap" style="max-height:320px;margin-top:10px;border:1px solid var(--border);border-radius:10px;">
        <table>
          <thead>
            <tr>
              <th>Protocol / Port</th>
              <th>Service</th>
              <th>Banner / Response</th>
              <th>State</th>
              <th style="text-align:right;">Action</th>
            </tr>
          </thead>
          <tbody id="svc-tbody"></tbody>
        </table>
      </div>

      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" onclick="closeSvcModal()">Close</button>
      </div>
    </div>
  </div>

  <!-- ===================================================================== -->
  <!-- MODAL 2: ADD / EDIT DEVICE                                            -->
  <!-- ===================================================================== -->
  <div id="dev-backdrop" class="modal-backdrop" onclick="if(event.target===this)closeDeviceModal()">
    <div class="modal">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 id="dev-modal-title" style="margin:0;">Add VM / Device</h3>
        <button type="button" class="btn btn-secondary btn-sm" onclick="closeDeviceModal()">✕</button>
      </div>
      <input type="hidden" id="dev-id" />
      <div class="form-grid">
        <div><label style="font-size:0.75rem;color:var(--muted);">IPv4 Address *</label><input type="text" id="f-ip" placeholder="192.168.1.50" class="mono" /></div>
        <div><label style="font-size:0.75rem;color:var(--muted);">Hostname</label><input type="text" id="f-hostname" placeholder="ubuntu-vm-01" /></div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Device Type</label>
          <select id="f-type">
            <option value="VM">VM</option>
            <option value="Container">Container</option>
            <option value="Physical">Physical</option>
            <option value="Network">Network</option>
            <option value="Unknown">Unknown</option>
          </select>
        </div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Allocation</label>
          <select id="f-alloc">
            <option value="Static">Static</option>
            <option value="Reserved">Reserved</option>
            <option value="DHCP">DHCP</option>
          </select>
        </div>
        <div><label style="font-size:0.75rem;color:var(--muted);">MAC Address</label><input type="text" id="f-mac" placeholder="52:54:00:12:34:56" class="mono" /></div>
        <div><label style="font-size:0.75rem;color:var(--muted);">Vendor</label><input type="text" id="f-vendor" placeholder="QEMU / KVM" /></div>
        <div><label style="font-size:0.75rem;color:var(--muted);">Host Username</label><input type="text" id="f-user" placeholder="ubuntu / root" class="mono" autocomplete="off" /></div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Host Password</label>
          <div style="display:flex;gap:6px;">
            <input type="password" id="f-pass" placeholder="••••••••" class="mono" autocomplete="new-password" />
            <button type="button" class="btn btn-secondary btn-sm" onclick="togglePassInput('f-pass', this)">Show</button>
          </div>
        </div>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" onclick="closeDeviceModal()">Cancel</button>
        <button type="button" class="btn" onclick="saveDevice()">Save Device</button>
      </div>
    </div>
  </div>

  <!-- ===================================================================== -->
  <!-- MODAL 3: REVIEW & APPROVE AUTO-DISCOVERED HOST                        -->
  <!-- ===================================================================== -->
  <div id="approve-backdrop" class="modal-backdrop" onclick="if(event.target===this)closeApproveModal()">
    <div class="modal" style="border:2px solid rgba(217,70,239,0.55);">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <div style="display:flex;align-items:center;gap:8px;">
          <span class="dot" style="background:#e879f9;width:9px;height:9px;"></span>
          <h3 style="margin:0;">Review &amp; Approve Host</h3>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="closeApproveModal()">✕</button>
      </div>
      <input type="hidden" id="approve-dev-id" />

      <div style="margin-top:12px;padding:12px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:11px;font-size:0.78rem;display:flex;flex-direction:column;gap:6px;">
        <div style="display:flex;justify-content:space-between;"><span style="color:var(--muted);">Detected IP:</span><strong id="approve-ip" class="mono" style="color:#e879f9;">—</strong></div>
        <div style="display:flex;justify-content:space-between;"><span style="color:var(--muted);">MAC Address:</span><span id="approve-mac" class="mono">—</span></div>
        <div style="display:flex;justify-content:space-between;"><span style="color:var(--muted);">Hardware Vendor:</span><span id="approve-vendor" style="color:var(--muted);">—</span></div>
        <div style="padding-top:6px;border-top:1px solid var(--border);">
          <span style="color:var(--muted);display:block;margin-bottom:5px;">Detected Protocols &amp; Services:</span>
          <div id="approve-svcs" style="display:flex;flex-wrap:wrap;gap:5px;"></div>
        </div>
      </div>

      <div class="form-grid">
        <div style="grid-column:1 / -1;">
          <label style="font-size:0.75rem;color:var(--muted);">Assign Hostname</label>
          <input type="text" id="approve-hostname" placeholder="e.g. ubuntu-node-01" />
        </div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Device Type</label>
          <select id="approve-type">
            <option value="VM">VM</option>
            <option value="Container">Container</option>
            <option value="Physical">Physical</option>
            <option value="Network">Network</option>
            <option value="Unknown">Unknown</option>
          </select>
        </div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Allocation Policy</label>
          <select id="approve-alloc">
            <option value="Static">Static</option>
            <option value="Reserved">Reserved</option>
            <option value="DHCP">DHCP</option>
          </select>
        </div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Host Username</label>
          <input type="text" id="approve-user" placeholder="ubuntu / root" class="mono" autocomplete="off" />
        </div>
        <div>
          <label style="font-size:0.75rem;color:var(--muted);">Host Password</label>
          <div style="display:flex;gap:6px;">
            <input type="password" id="approve-pass" placeholder="••••••••" class="mono" autocomplete="new-password" />
            <button type="button" class="btn btn-secondary btn-sm" onclick="togglePassInput('approve-pass', this)">Show</button>
          </div>
        </div>
      </div>

      <div class="modal-actions" style="justify-content:space-between;">
        <button type="button" id="approve-reject-btn" class="btn btn-danger">Reject &amp; Ignore</button>
        <div style="display:flex;gap:8px;">
          <button type="button" class="btn btn-secondary" onclick="closeApproveModal()">Cancel</button>
          <button type="button" class="btn btn-success" onclick="confirmApproveModal()">Approve Host</button>
        </div>
      </div>
    </div>
  </div>

  <!-- ===================================================================== -->
  <!-- MODAL 4: REMOVE / REJECT IP CONFIRMATION                              -->
  <!-- ===================================================================== -->
  <div id="delete-backdrop" class="modal-backdrop" onclick="if(event.target===this)closeDeleteModal()">
    <div class="modal modal-sm">
      <h3 style="margin:0 0 8px 0;">Remove / Reject IP Entry</h3>
      <p id="delete-msg" style="font-size:0.82rem;color:var(--muted);margin:0 0 12px 0;">Are you sure you want to remove this IP from IPAM?</p>
      <label style="display:flex;align-items:center;gap:8px;font-size:0.78rem;cursor:pointer;">
        <input type="checkbox" id="delete-ignore-cb" />
        <span>Add IP to Ignored List so future scans skip it</span>
      </label>
      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" onclick="closeDeleteModal()">Cancel</button>
        <button type="button" id="confirm-delete-btn" class="btn btn-danger">Remove</button>
      </div>
    </div>
  </div>

  <!-- ===================================================================== -->
  <!-- MODAL 5: HOST NOTES                                                   -->
  <!-- ===================================================================== -->
  <div id="notes-backdrop" class="modal-backdrop" onclick="if(event.target===this)closeNotesModal()">
    <div class="modal">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <div>
          <h3 style="margin:0;">Host Notes</h3>
          <div id="notes-sub" class="mono" style="font-size:0.78rem;color:#60a5fa;margin-top:3px;"></div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="closeNotesModal()">✕</button>
      </div>
      <input type="hidden" id="notes-dev-id" />
      <div style="margin-top:12px;">
        <textarea id="notes-text" rows="6" placeholder="Documentation, OS, VLAN, firewall rules, remarks..."></textarea>
      </div>
      <div class="modal-actions" style="justify-content:space-between;">
        <button type="button" class="btn btn-danger btn-sm" onclick="document.getElementById('notes-text').value=''">Clear</button>
        <div style="display:flex;gap:8px;">
          <button type="button" class="btn btn-secondary" onclick="closeNotesModal()">Cancel</button>
          <button type="button" class="btn" onclick="saveHostNotes()">Save Notes</button>
        </div>
      </div>
    </div>
  </div>

  <!-- ===================================================================== -->
  <!-- MODAL 6: IGNORED / REJECTED IPS                                       -->
  <!-- ===================================================================== -->
  <div id="ignored-backdrop" class="modal-backdrop" onclick="if(event.target===this)closeIgnoredModal()">
    <div class="modal">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <div>
          <h3 style="margin:0;">Ignored / Rejected IPv4 Addresses</h3>
          <div style="font-size:0.76rem;color:var(--muted);margin-top:2px;">Skipped during scans until restored.</div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="closeIgnoredModal()">✕</button>
      </div>
      <div class="table-wrap" style="max-height:300px;margin-top:12px;border:1px solid var(--border);border-radius:10px;">
        <table>
          <thead>
            <tr>
              <th>IP Address</th>
              <th>Hostname</th>
              <th>MAC</th>
              <th style="text-align:right;">Action</th>
            </tr>
          </thead>
          <tbody id="ignored-tbody"></tbody>
        </table>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-secondary" onclick="closeIgnoredModal()">Close</button>
      </div>
    </div>
  </div>

  <script>
    const THEME_KEY = 'simpleipam_theme_mode';
    let themeMode = localStorage.getItem(THEME_KEY) || 'dark';
    let devices = [];
    let ignoredHosts = [];
    let revealedIds = new Set();
    let expandedNets = new Set();
    let pinnedPrefixes = new Set();
    let accordions = { approved: true, unapproved: true };
    let activeTab = 'inventory';

    const SCAN_METHOD_PROFILES = {
      light: {
        label: 'Light',
        tier: 'Fast Reachability',
        badgeClass: 'b-online',
        chips: ['Layer-2 ARP', 'ICMP Echo Ping', 'MAC OUI & rDNS']
      },
      normal: {
        label: 'Normal',
        tier: 'Balanced',
        badgeClass: 'b-approved',
        chips: ['ARP + ICMP', 'Top TCP & UDP Ports', 'Service Banners']
      },
      heavy: {
        label: 'Heavy',
        tier: 'Deep Audit',
        badgeClass: 'b-pending',
        chips: ['ARP + ICMP', 'All TCP 1–65535', 'All UDP 1–65535', 'Deep Version Audit']
      }
    };

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    function showBanner(msg, isErr = false) {
      const b = document.getElementById('banner');
      b.textContent = msg;
      b.style.borderColor = isErr ? '#ef4444' : '#3b82f6';
      b.style.color = isErr ? '#fca5a5' : 'var(--text)';
      b.style.display = 'block';
      clearTimeout(window._bannerTimer);
      window._bannerTimer = setTimeout(() => { b.style.display = 'none'; }, 3500);
    }

    function applyTheme(m) {
      themeMode = ['dark', 'light', 'auto'].includes(m) ? m : 'dark';
      localStorage.setItem(THEME_KEY, themeMode);
      const eff = themeMode === 'auto'
        ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
        : themeMode;
      document.documentElement.setAttribute('data-theme', eff);
      const lbl = document.getElementById('theme-dd-label');
      if (lbl) lbl.textContent = themeMode === 'light' ? '☀️ Light' : (themeMode === 'auto' ? '🖥️ Auto' : '🌙 Dark');
    }

    function cycleTheme(e) {
      if (e) e.stopPropagation();
      const order = ['dark', 'light', 'auto'];
      applyTheme(order[(order.indexOf(themeMode) + 1) % order.length]);
    }

    function toggleUserMenu(e) {
      if (e) e.stopPropagation();
      document.getElementById('user-dropdown').classList.toggle('hidden');
    }

    function closeUserMenu() {
      document.getElementById('user-dropdown').classList.add('hidden');
    }

    document.addEventListener('click', e => {
      const wrap = document.getElementById('user-menu-wrap');
      if (wrap && !wrap.contains(e.target)) closeUserMenu();
    });

    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        closeUserMenu();
        closeSvcModal();
        closeDeviceModal();
        closeApproveModal();
        closeDeleteModal();
        closeNotesModal();
        closeIgnoredModal();
      }
    });

    async function api(url, opts = {}) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      try {
        const res = await fetch(url, { ...opts, signal: controller.signal });
        if (res.status === 401) { window.location.href = '/login'; return null; }
        return res;
      } catch (e) {
        if (e && e.name !== 'AbortError') showBanner('Network error communicating with SimpleIPAM server.', true);
        return null;
      } finally {
        clearTimeout(timer);
      }
    }

    async function safeJson(res) {
      try { return await res.json(); } catch (e) { return null; }
    }

    function fmtDuration(sec) {
      const s = Math.max(0, Math.floor(Number(sec) || 0));
      const m = Math.floor(s / 60);
      const rem = s % 60;
      if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
      if (m > 0) return `${m}m ${String(rem).padStart(2, '0')}s`;
      return `${rem}s`;
    }

    function switchTab(name) {
      activeTab = name;
      ['inventory', 'map', 'scanner', 'logs'].forEach(t => {
        document.getElementById(`tab-${t}`).classList.toggle('active', t === name);
        document.getElementById(`panel-${t}`).classList.toggle('hidden', t !== name);
      });
      if (name === 'map') renderMap();
      if (name === 'scanner') { loadTasks(); renderDiscoveryPendingQueue(); updateTargetPreview(); updateMethodPreview(); }
      if (name === 'logs') loadLogs();
    }

    function toggleAccordion(key) {
      accordions[key] = !accordions[key];
      document.getElementById(`body-${key}`).classList.toggle('hidden', !accordions[key]);
      document.getElementById(`chev-${key}`).textContent = accordions[key] ? '▼' : '▶';
    }

    function focusSection(key) {
      switchTab('inventory');
      if (!accordions[key]) toggleAccordion(key);
    }

    function scrollTable(key, dx) {
      const w = document.getElementById(`wrap-${key}`);
      if (w) w.scrollBy({ left: dx, behavior: 'smooth' });
    }

    function updateScrollStrip(key) {
      const w = document.getElementById(`wrap-${key}`);
      const pctEl = document.getElementById(`scroll-pct-${key}`);
      const thumbEl = document.getElementById(`scroll-thumb-${key}`);
      if (!w || !pctEl || !thumbEl) return;
      const max = Math.max(0, w.scrollWidth - w.clientWidth);
      if (max <= 2) {
        pctEl.textContent = '100%';
        thumbEl.style.width = '100%';
        thumbEl.style.marginLeft = '0%';
        return;
      }
      const ratio = w.scrollLeft / max;
      const thumbW = Math.max(20, Math.round((w.clientWidth / w.scrollWidth) * 100));
      pctEl.textContent = `${Math.round(ratio * 100)}%`;
      thumbEl.style.width = `${thumbW}%`;
      thumbEl.style.marginLeft = `${ratio * (100 - thumbW)}%`;
    }

    function getSlash24Prefix(ip) {
      const m = String(ip || '').match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}/);
      return m ? m[1] : null;
    }

    function isValidIPv4(ip) {
      const parts = String(ip || '').trim().split('.');
      if (parts.length !== 4) return false;
      return parts.every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
    }

    function ipToNumber(ip) {
      const p = String(ip || '0.0.0.0').split('.').map(Number);
      if (p.length !== 4 || p.some(isNaN)) return 0;
      return (((p[0] << 24) >>> 0) + ((p[1] << 16) >>> 0) + ((p[2] << 8) >>> 0) + (p[3] >>> 0)) >>> 0;
    }

    function parseScanTargetClient(raw) {
      const val = String(raw || '').trim();
      if (!val || val.includes(':')) return null;
      if (!val.includes('/') && !val.includes('-')) {
        if (!isValidIPv4(val)) return null;
        return { kind: 'single', label: 'Single Host', count: 1 };
      }
      if (val.includes('-') && !val.includes('/')) {
        const parts = val.split('-').map(s => s.trim());
        if (parts.length !== 2 || !isValidIPv4(parts[0])) return null;
        const startNum = ipToNumber(parts[0]);
        let endNum = 0;
        if (/^\d{1,3}$/.test(parts[1])) {
          const oct = Number(parts[1]);
          if (oct < 0 || oct > 255) return null;
          const sOcts = parts[0].split('.');
          endNum = ipToNumber(`${sOcts[0]}.${sOcts[1]}.${sOcts[2]}.${oct}`);
        } else if (isValidIPv4(parts[1])) {
          endNum = ipToNumber(parts[1]);
        } else {
          return null;
        }
        if (endNum < startNum) return null;
        const count = (endNum - startNum) + 1;
        if (count > 4096) return null;
        return { kind: 'range', label: 'IP Range', count };
      }
      const m = val.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
      if (!m || !isValidIPv4(m[1])) return null;
      const mask = Number(m[2]);
      if (mask < 20 || mask > 32) return null;
      const total = 2 ** (32 - mask);
      const count = mask >= 31 ? total : Math.max(1, total - 2);
      return { kind: 'subnet', label: 'Subnet', count };
    }

    async function loadAll() {
      const [devRes, ignRes] = await Promise.all([api('/api/devices'), api('/api/ignored')]);
      if (devRes && devRes.ok) devices = (await safeJson(devRes)) || [];
      if (ignRes && ignRes.ok) ignoredHosts = (await safeJson(ignRes)) || [];

      const approved = devices.filter(d => Boolean(d.approved));
      const pending = devices.filter(d => !d.approved);
      const online = devices.filter(d => Boolean(d.is_online));

      document.getElementById('stat-total').textContent = devices.length;
      document.getElementById('stat-online').textContent = online.length;
      document.getElementById('stat-approved').textContent = approved.length;
      document.getElementById('stat-pending').textContent = pending.length;

      document.getElementById('badge-inv').textContent = devices.length;
      document.getElementById('badge-scan').textContent = pending.length;
      document.getElementById('ignored-dd-count').textContent = ignoredHosts.length;

      const prefixes = [...new Set(devices.map(d => getSlash24Prefix(d.ip_address)).filter(Boolean))];
      if (expandedNets.size === 0 && prefixes.length > 0) expandedNets.add(prefixes[0]);
      document.getElementById('badge-map').textContent = `${Math.max(1, prefixes.length)} /24`;

      const netSel = document.getElementById('inv-net-filter');
      const prevNet = netSel.value;
      netSel.innerHTML = '<option value="">All /24 Networks</option>' + prefixes.map(p => `<option value="${esc(p)}">${esc(p)}.0/24</option>`).join('');
      if (prefixes.includes(prevNet)) netSel.value = prevNet;

      renderInventory();
      renderDiscoveryPendingQueue();
      if (activeTab === 'map') renderMap();
    }

    function toggleCredReveal(id) {
      if (revealedIds.has(id)) revealedIds.delete(id);
      else revealedIds.add(id);
      renderInventory();
    }

    function copyPassById(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev || !dev.host_password) return;
      const ta = document.createElement('textarea');
      ta.value = dev.host_password;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        showBanner(`Copied password for ${dev.ip_address}`);
      } catch (e) {
        showBanner('Unable to copy password', true);
      } finally {
        document.body.removeChild(ta);
      }
    }

    function buildProtoPillHtml(d) {
      const svcs = Array.isArray(d.services) ? d.services : [];
      const protoTitle = svcs.map(s => s.port ? `${s.port}/${s.proto} ${s.name}` : `${s.proto}`).join(', ') || 'Click to probe protocols & ports';
      return `<button type="button" class="proto-pill mono" title="${esc(protoTitle)}" onclick="openSvcModal(${d.id})">${svcs.length} ${svcs.length === 1 ? 'Protocol' : 'Protocols'} ↗</button>`;
    }

    function buildRowHtml(d) {
      const protoBtn = buildProtoPillHtml(d);
      const hasCred = Boolean(d.host_username || d.host_password);
      const shown = revealedIds.has(d.id);
      const credHtml = !hasCred
        ? '<span style="color:var(--muted)">—</span>'
        : shown
          ? `<span class="mono">${esc(d.host_username || '—')} / <strong style="color:#f59e0b">${esc(d.host_password || '—')}</strong></span>
             <button type="button" class="btn btn-secondary btn-sm" onclick="toggleCredReveal(${d.id})">Hide</button>
             ${d.host_password ? `<button type="button" class="btn btn-secondary btn-sm" onclick="copyPassById(${d.id})">Copy</button>` : ''}`
          : `<span class="mono" style="color:var(--muted)">•••• / ••••••••</span> <button type="button" class="btn btn-secondary btn-sm" onclick="toggleCredReveal(${d.id})">Show</button>`;

      const noteBtn = `<button type="button" class="btn ${d.notes ? '' : 'btn-secondary'} btn-sm" title="${esc(d.notes || 'Add note')}" onclick="openNotesModal(${d.id})">${d.notes ? 'View Note' : '+ Note'}</button>`;

      const actions = !d.approved
        ? `<button type="button" class="btn btn-success btn-sm" onclick="approveOne(${d.id})">Approve</button>
           <button type="button" class="btn btn-secondary btn-sm" onclick="openApproveModal(${d.id})">Review</button>
           <button type="button" class="btn btn-danger btn-sm" onclick="openDeleteModal(${d.id}, true)">Reject</button>`
        : `<button type="button" class="btn btn-secondary btn-sm" onclick="openDeviceModalById(${d.id})">Edit</button>
           <button type="button" class="btn btn-danger btn-sm" onclick="openDeleteModal(${d.id}, false)">Del</button>`;

      return `
        <tr>
          <td class="mono sticky-left" style="font-weight:700;${!d.approved ? 'color:#e879f9;' : ''}">${esc(d.ip_address)}</td>
          <td>${esc(d.hostname) || '<span style="color:var(--muted)">—</span>'}</td>
          <td><span class="badge">${esc(d.device_type)}</span></td>
          <td><span class="badge ${d.approved ? 'b-approved' : 'b-pending'}">${d.approved ? esc(d.allocation_type) : 'Not Approved'}</span></td>
          <td><span class="mono">${esc(d.mac_address) || '—'}</span>${d.vendor ? ` <span style="color:var(--muted);font-size:0.75rem">&middot; ${esc(d.vendor)}</span>` : ''}</td>
          <td>${protoBtn}</td>
          <td>${credHtml}</td>
          <td><span class="badge ${d.is_online ? 'b-online' : 'b-offline'}">${d.is_online ? 'Online' : 'Offline'}</span></td>
          <td class="mono" style="font-size:0.75rem;color:var(--muted)">${esc(d.last_seen) || 'Never'}</td>
          <td>${noteBtn}</td>
          <td class="sticky-right">${actions}</td>
        </tr>
      `;
    }

    function renderInventory() {
      const q = (document.getElementById('inv-search').value || '').trim().toLowerCase();
      const netF = document.getElementById('inv-net-filter').value;
      const typeF = document.getElementById('inv-type-filter').value;
      const statusF = document.getElementById('inv-status-filter').value;

      const filtered = devices.filter(d => {
        if (netF && getSlash24Prefix(d.ip_address) !== netF) return false;
        if (typeF && d.device_type !== typeF) return false;
        if (statusF !== '' && String(d.is_online) !== statusF) return false;
        if (q) {
          const svcStr = (d.services || []).map(s => `${s.port} ${s.proto} ${s.name} ${s.banner}`).join(' ');
          const hay = `${d.ip_address} ${d.hostname} ${d.mac_address} ${d.vendor} ${d.host_username || ''} ${svcStr} ${d.notes || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      const appList = filtered.filter(d => Boolean(d.approved));
      const unappList = filtered.filter(d => !d.approved);

      document.getElementById('approved-count').textContent = appList.length;
      document.getElementById('approved-online-pill').textContent = `${appList.filter(d => d.is_online).length} Online`;
      document.getElementById('approved-offline-pill').textContent = `${appList.filter(d => !d.is_online).length} Offline`;
      document.getElementById('approved-tbody').innerHTML = appList.length
        ? appList.map(buildRowHtml).join('')
        : '<tr><td colspan="11" style="text-align:center;color:var(--muted);padding:24px;">No approved devices match your filter.</td></tr>';

      document.getElementById('unapproved-count').textContent = unappList.length;
      document.getElementById('unapproved-online-pill').textContent = `${unappList.filter(d => d.is_online).length} Online`;
      document.getElementById('approve-all-inv-btn').classList.toggle('hidden', unappList.length === 0);
      document.getElementById('unapproved-tbody').innerHTML = unappList.length
        ? unappList.map(buildRowHtml).join('')
        : '<tr><td colspan="11" style="text-align:center;color:var(--muted);padding:24px;">No unapproved hosts pending review.</td></tr>';

      updateScrollStrip('approved');
      updateScrollStrip('unapproved');
    }

    function toggleTableHeight() {
      const exp = document.getElementById('inv-height-mode').value === 'expanded';
      document.getElementById('wrap-approved').classList.toggle('expanded', exp);
      document.getElementById('wrap-unapproved').classList.toggle('expanded', exp);
    }

    // =========================================================================
    // SUBNET MAP
    // =========================================================================
    function pinCustomSlash24() {
      const p = getSlash24Prefix(document.getElementById('map-custom-cidr').value);
      if (!p) { showBanner('Enter a valid IPv4 network like 10.20.30.0/24', true); return; }
      pinnedPrefixes.add(p);
      expandedNets.add(p);
      renderMap();
    }

    function expandAllMaps() {
      devices.forEach(d => { const p = getSlash24Prefix(d.ip_address); if (p) expandedNets.add(p); });
      pinnedPrefixes.forEach(p => expandedNets.add(p));
      renderMap();
    }

    function collapseAllMaps() {
      expandedNets.clear();
      renderMap();
    }

    function renderMap() {
      const highlight = document.getElementById('map-filter').value;
      const byPrefix = {};
      devices.forEach(d => {
        const p = getSlash24Prefix(d.ip_address);
        if (!p) return;
        byPrefix[p] = byPrefix[p] || {};
        byPrefix[p][d.ip_address] = d;
      });
      pinnedPrefixes.forEach(p => { byPrefix[p] = byPrefix[p] || {}; });
      if (Object.keys(byPrefix).length === 0) byPrefix['192.168.1'] = {};

      const container = document.getElementById('map-networks-list');
      container.innerHTML = '';

      Object.keys(byPrefix).sort().forEach(prefix => {
        const mapByIp = byPrefix[prefix];
        const devsInNet = Object.values(mapByIp);
        const used = devsInNet.length;
        const onlineCnt = devsInNet.filter(d => d.is_online).length;
        const pendingCnt = devsInNet.filter(d => !d.approved).length;
        const isOpen = expandedNets.has(prefix);

        const card = document.createElement('section');
        card.className = 'panel';
        card.style.overflow = 'hidden';

        const head = document.createElement('div');
        head.className = 'sec-head';
        head.onclick = () => {
          if (expandedNets.has(prefix)) expandedNets.delete(prefix);
          else expandedNets.add(prefix);
          renderMap();
        };
        head.innerHTML = `
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;">
            <span class="mono" style="color:#60a5fa;">${isOpen ? '▼' : '▶'}</span>
            <strong class="mono">${esc(prefix)}.0/24</strong>
            <span style="color:var(--muted);font-size:0.76rem;">(${used}/254 allocated)</span>
            ${pendingCnt > 0 ? `<span class="badge b-pending">${pendingCnt} Not Approved</span>` : ''}
          </div>
          <span class="badge b-online">${onlineCnt} online</span>
        `;
        card.appendChild(head);

        if (isOpen) {
          const grid = document.createElement('div');
          grid.className = 'map-grid';
          for (let i = 1; i <= 254; i++) {
            const ip = `${prefix}.${i}`;
            const dev = mapByIp[ip];
            const cell = document.createElement('div');
            const kind = !dev ? 'free' : (!dev.approved ? 'pending' : (dev.is_online ? 'online' : 'offline'));
            cell.className = `ip-cell mono ${kind === 'free' ? '' : kind}${highlight !== 'all' && highlight !== kind ? ' dimmed' : ''}`;
            cell.textContent = `.${i}`;
            if (!dev) {
              cell.title = `${ip} — Free (Click to add)`;
              cell.onclick = () => openDeviceModalWithIp(ip);
            } else if (!dev.approved) {
              cell.title = `${ip} — Not Approved (Click to review & approve)`;
              cell.onclick = () => openApproveModal(dev.id);
            } else {
              cell.title = `${ip} | ${dev.hostname || 'Unnamed'} — Click to inspect protocols`;
              cell.onclick = () => openSvcModal(dev.id);
            }
            grid.appendChild(cell);
          }
          card.appendChild(grid);
        }
        container.appendChild(card);
      });
    }

    // =========================================================================
    // PROTOCOLS / SERVICES MODAL
    // =========================================================================
    function openSvcModal(devId) {
      const dev = devices.find(d => d.id === devId);
      if (!dev) return;
      document.getElementById('svc-dev-id').value = dev.id;
      document.getElementById('svc-sub').textContent = `${dev.ip_address}${dev.hostname ? ' — ' + dev.hostname : ''}`;
      document.getElementById('svc-last-probed').textContent = dev.last_probed || dev.last_seen || 'Not probed yet';
      document.getElementById('svc-filter').value = '';
      renderSvcTable();
      document.getElementById('svc-backdrop').style.display = 'flex';
    }

    function closeSvcModal() { document.getElementById('svc-backdrop').style.display = 'none'; }

    function renderSvcTable() {
      const devId = Number(document.getElementById('svc-dev-id').value);
      const dev = devices.find(d => d.id === devId);
      if (!dev) return;
      const q = (document.getElementById('svc-filter').value || '').trim().toLowerCase();
      const svcs = (dev.services || []).map((s, idx) => ({ ...s, _idx: idx })).filter(s => {
        if (!q) return true;
        return `${s.port} ${s.proto} ${s.name} ${s.banner}`.toLowerCase().includes(q);
      });
      const tbody = document.getElementById('svc-tbody');
      tbody.innerHTML = svcs.length
        ? svcs.map(s => `
            <tr>
              <td class="mono" style="font-weight:700;">${s.port ? `${esc(s.port)}/${esc(s.proto)}` : esc(s.proto)}</td>
              <td>${esc(s.name)}</td>
              <td class="mono" style="color:var(--muted);">${esc(s.banner || '—')}</td>
              <td><span class="badge b-online">${esc(s.state || 'open')}</span></td>
              <td style="text-align:right;"><button type="button" class="btn btn-danger btn-sm" onclick="deleteSvc(${dev.id}, ${s._idx})">Remove</button></td>
            </tr>
          `).join('')
        : '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:20px;">No detected protocols yet. Click "Probe Now" or "+ Add Custom".</td></tr>';
    }

    async function probeSingleIp() {
      const devId = Number(document.getElementById('svc-dev-id').value);
      const mode = document.getElementById('svc-probe-mode').value;
      const custom_ports = document.getElementById('svc-custom-ports').value;
      const btn = document.getElementById('svc-probe-btn');
      btn.disabled = true;
      btn.textContent = 'Probing...';
      try {
        const res = await api(`/api/devices/${devId}/probe-services`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode, custom_ports })
        });
        const data = res ? await safeJson(res) : null;
        if (!res || !res.ok) {
          showBanner((data && data.error) || 'Service probe failed', true);
          return;
        }
        await loadAll();
        openSvcModal(devId);
        showBanner(`Probe complete: ${(data.services || []).length} protocols recorded`);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Probe Now';
      }
    }

    async function saveCustomSvc() {
      const devId = Number(document.getElementById('svc-dev-id').value);
      const payload = {
        proto: document.getElementById('man-proto').value,
        port: Number(document.getElementById('man-port').value || 0),
        name: document.getElementById('man-name').value,
        banner: document.getElementById('man-banner').value
      };
      const res = await api(`/api/devices/${devId}/services`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (res && res.ok) {
        document.getElementById('add-custom-svc-box').classList.add('hidden');
        await loadAll();
        openSvcModal(devId);
        showBanner('Custom protocol/port added');
      }
    }

    async function deleteSvc(devId, idx) {
      const res = await api(`/api/devices/${devId}/services/${idx}`, { method: 'DELETE' });
      if (res && res.ok) {
        await loadAll();
        openSvcModal(devId);
      }
    }

    // =========================================================================
    // ADD / EDIT / APPROVE / REJECT / DELETE / NOTES / IGNORED MODALS
    // =========================================================================
    function openDeviceModalById(id) {
      const dev = id ? devices.find(d => d.id === id) : null;
      document.getElementById('dev-modal-title').textContent = dev ? 'Edit VM / Device' : 'Add VM / Device';
      document.getElementById('dev-id').value = dev ? dev.id : '';
      document.getElementById('f-ip').value = dev ? dev.ip_address : '';
      document.getElementById('f-hostname').value = dev ? (dev.hostname || '') : '';
      document.getElementById('f-type').value = dev ? (dev.device_type === 'Unknown' ? 'VM' : (dev.device_type || 'VM')) : 'VM';
      document.getElementById('f-alloc').value = dev ? (dev.allocation_type === 'Discovered' ? 'Static' : (dev.allocation_type || 'Static')) : 'Static';
      document.getElementById('f-mac').value = dev ? (dev.mac_address || '') : '';
      document.getElementById('f-vendor').value = dev ? (dev.vendor || '') : '';
      document.getElementById('f-user').value = dev ? (dev.host_username || '') : '';
      document.getElementById('f-pass').value = dev ? (dev.host_password || '') : '';
      document.getElementById('f-pass').type = 'password';
      document.getElementById('dev-backdrop').style.display = 'flex';
    }

    function openDeviceModalWithIp(presetIp) {
      openDeviceModalById(0);
      document.getElementById('f-ip').value = presetIp || '';
    }

    function closeDeviceModal() { document.getElementById('dev-backdrop').style.display = 'none'; }

    function togglePassInput(id, btn) {
      const el = document.getElementById(id);
      const isP = el.type === 'password';
      el.type = isP ? 'text' : 'password';
      btn.textContent = isP ? 'Hide' : 'Show';
    }

    async function saveDevice() {
      const id = document.getElementById('dev-id').value;
      const payload = {
        ip_address: document.getElementById('f-ip').value,
        hostname: document.getElementById('f-hostname').value,
        device_type: document.getElementById('f-type').value,
        allocation_type: document.getElementById('f-alloc').value,
        mac_address: document.getElementById('f-mac').value,
        vendor: document.getElementById('f-vendor').value,
        host_username: document.getElementById('f-user').value,
        host_password: document.getElementById('f-pass').value,
        approved: true
      };
      const res = await api(id ? `/api/devices/${id}` : '/api/devices', {
        method: id ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = res ? await safeJson(res) : null;
      if (!res || !res.ok) {
        showBanner((data && data.error) || 'Failed to save device', true);
        return;
      }
      closeDeviceModal();
      await loadAll();
      showBanner(`Saved ${payload.ip_address}`);
    }

    async function approveOne(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      const res = await api(`/api/devices/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          approved: true,
          device_type: dev.device_type === 'Unknown' ? 'VM' : dev.device_type,
          allocation_type: dev.allocation_type === 'Discovered' ? 'Static' : dev.allocation_type
        })
      });
      const data = res ? await safeJson(res) : null;
      if (!res || !res.ok) {
        showBanner((data && data.error) || 'Failed to approve host', true);
        return;
      }
      await loadAll();
      showBanner(`Approved ${dev.ip_address}`);
    }

    async function approveAllPending() {
      const res = await api('/api/devices/approve-all', { method: 'POST' });
      if (res && res.ok) {
        await loadAll();
        showBanner('Approved all pending hosts');
      }
    }

    function openApproveModal(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('approve-dev-id').value = dev.id;
      document.getElementById('approve-ip').textContent = dev.ip_address;
      document.getElementById('approve-mac').textContent = dev.mac_address || '—';
      document.getElementById('approve-vendor').textContent = dev.vendor || '—';
      document.getElementById('approve-hostname').value = dev.hostname || '';
      document.getElementById('approve-type').value = dev.device_type === 'Unknown' ? 'VM' : (dev.device_type || 'VM');
      document.getElementById('approve-alloc').value = 'Static';
      document.getElementById('approve-user').value = dev.host_username || '';
      document.getElementById('approve-pass').value = dev.host_password || '';
      document.getElementById('approve-pass').type = 'password';

      const svcs = Array.isArray(dev.services) ? dev.services : [];
      document.getElementById('approve-svcs').innerHTML = svcs.length
        ? svcs.map(s => `<span class="badge b-sky mono">${esc(s.port ? `${s.port}/${s.proto} ${s.name}` : s.proto)}</span>`).join('')
        : '<span style="color:var(--muted);">No services fingerprinted yet</span>';

      document.getElementById('approve-reject-btn').onclick = () => {
        closeApproveModal();
        openDeleteModal(dev.id, true);
      };

      document.getElementById('approve-backdrop').style.display = 'flex';
    }

    function closeApproveModal() { document.getElementById('approve-backdrop').style.display = 'none'; }

    async function confirmApproveModal() {
      const id = Number(document.getElementById('approve-dev-id').value);
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      const payload = {
        hostname: document.getElementById('approve-hostname').value,
        device_type: document.getElementById('approve-type').value,
        allocation_type: document.getElementById('approve-alloc').value,
        host_username: document.getElementById('approve-user').value,
        host_password: document.getElementById('approve-pass').value,
        approved: true
      };
      const res = await api(`/api/devices/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = res ? await safeJson(res) : null;
      if (!res || !res.ok) {
        showBanner((data && data.error) || 'Failed to approve host', true);
        return;
      }
      closeApproveModal();
      await loadAll();
      showBanner(`Approved ${dev.ip_address}`);
    }

    function openDeleteModal(id, defaultIgnore = false) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('delete-msg').textContent = `Are you sure you want to remove ${dev.ip_address}${dev.hostname ? ' (' + dev.hostname + ')' : ''} from IPAM?`;
      document.getElementById('delete-ignore-cb').checked = Boolean(defaultIgnore);
      document.getElementById('confirm-delete-btn').onclick = async () => {
        const shouldIgnore = document.getElementById('delete-ignore-cb').checked;
        const res = await api(`/api/devices/${id}?ignore=${shouldIgnore ? '1' : '0'}`, { method: 'DELETE' });
        const data = res ? await safeJson(res) : null;
        if (!res || !res.ok) {
          showBanner((data && data.error) || 'Failed to remove entry', true);
          return;
        }
        closeDeleteModal();
        await loadAll();
        showBanner(shouldIgnore ? `Removed ${dev.ip_address} & added to Ignored IPs` : `Removed ${dev.ip_address}`);
      };
      document.getElementById('delete-backdrop').style.display = 'flex';
    }

    function closeDeleteModal() { document.getElementById('delete-backdrop').style.display = 'none'; }

    // Notes Modal
    function openNotesModal(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('notes-dev-id').value = dev.id;
      document.getElementById('notes-sub').textContent = `${dev.ip_address}${dev.hostname ? ' — ' + dev.hostname : ''}`;
      document.getElementById('notes-text').value = dev.notes || '';
      document.getElementById('notes-backdrop').style.display = 'flex';
    }

    function closeNotesModal() { document.getElementById('notes-backdrop').style.display = 'none'; }

    async function saveHostNotes() {
      const id = document.getElementById('notes-dev-id').value;
      const notes = document.getElementById('notes-text').value;
      const res = await api(`/api/devices/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes })
      });
      if (res && res.ok) {
        closeNotesModal();
        await loadAll();
        showBanner('Host notes saved');
      }
    }

    // Ignored IPs Modal
    function openIgnoredModal() {
      const tbody = document.getElementById('ignored-tbody');
      tbody.innerHTML = ignoredHosts.length
        ? ignoredHosts.map(h => `
            <tr>
              <td class="mono" style="font-weight:700;">${esc(h.ip_address)}</td>
              <td>${esc(h.hostname) || '—'}</td>
              <td class="mono" style="color:var(--muted)">${esc(h.mac_address) || '—'}</td>
              <td style="text-align:right;"><button type="button" class="btn btn-secondary btn-sm" onclick="restoreIgnored('${esc(h.ip_address)}')">Allow Again</button></td>
            </tr>
          `).join('')
        : '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px;">No ignored IPv4 addresses.</td></tr>';
      document.getElementById('ignored-backdrop').style.display = 'flex';
    }

    function closeIgnoredModal() { document.getElementById('ignored-backdrop').style.display = 'none'; }

    async function restoreIgnored(ip) {
      const res = await api(`/api/ignored/${encodeURIComponent(ip)}`, { method: 'DELETE' });
      if (res && res.ok) {
        await loadAll();
        openIgnoredModal();
        showBanner(`${ip} allowed again`);
      }
    }

    // =========================================================================
    // DISCOVERY ENGINE, SCHEDULED TASKS & PENDING REVIEW QUEUE
    // =========================================================================
    function updateTargetPreview() {
      const inp = document.getElementById('scan-target');
      const badge = document.getElementById('scan-target-badge');
      const scopeEl = document.getElementById('tele-scope');
      if (!inp || !badge) return;
      const parsed = parseScanTargetClient(inp.value);
      if (parsed) {
        const unit = parsed.count === 1 ? 'Host' : 'IPs';
        badge.textContent = `${parsed.label} · ${parsed.count} ${unit}`;
        badge.className = 'badge b-sky mono';
        if (scopeEl && !window._scanIsRunning) scopeEl.textContent = `${parsed.count} ${unit}`;
      } else {
        badge.textContent = 'Invalid Target';
        badge.className = 'badge b-danger mono';
        if (scopeEl && !window._scanIsRunning) scopeEl.textContent = '—';
      }
    }

    function updateMethodPreview() {
      const method = document.getElementById('scan-method')?.value || 'normal';
      const profile = SCAN_METHOD_PROFILES[method] || SCAN_METHOD_PROFILES.normal;
      const el = document.getElementById('method-summary-chips');
      if (!el) return;
      const chips = profile.chips.map(c => `<span class="badge mono">${esc(c)}</span>`).join('');
      el.innerHTML = `<span class="badge ${profile.badgeClass}">${esc(profile.label)} &middot; ${esc(profile.tier)}</span>${chips}`;
    }

    function onTargetModeChange() {
      const mode = document.getElementById('scan-target-mode')?.value || 'auto';
      const inp = document.getElementById('scan-target');
      if (!inp) return;
      if (mode === 'subnet' && !inp.value.includes('/')) inp.value = '192.168.1.0/24';
      else if (mode === 'range' && !inp.value.includes('-')) inp.value = '192.168.1.10-50';
      else if (mode === 'single' && (inp.value.includes('/') || inp.value.includes('-'))) inp.value = '192.168.1.20';
      updateTargetPreview();
    }

    function applyTargetPreset(val, mode) {
      const inp = document.getElementById('scan-target');
      const sel = document.getElementById('scan-target-mode');
      if (inp) inp.value = val;
      if (sel && mode) sel.value = mode;
      updateTargetPreview();
    }

    function renderDiscoveryPendingQueue() {
      const pending = devices.filter(d => !d.approved);
      const pill = document.getElementById('disc-pending-pill');
      const appBtn = document.getElementById('disc-approve-all-btn');
      const tbody = document.getElementById('disc-pending-tbody');
      if (pill) pill.textContent = `${pending.length} pending`;
      if (appBtn) appBtn.classList.toggle('hidden', pending.length === 0);
      if (!tbody) return;

      tbody.innerHTML = pending.length
        ? pending.map(d => `
            <tr>
              <td class="mono" style="font-weight:700;color:#e879f9;">${esc(d.ip_address)}</td>
              <td>${esc(d.hostname) || '<span style="color:var(--muted)">—</span>'}</td>
              <td><span class="mono">${esc(d.mac_address) || '—'}</span>${d.vendor ? ` <span style="color:var(--muted);font-size:0.75rem">&middot; ${esc(d.vendor)}</span>` : ''}</td>
              <td>${buildProtoPillHtml(d)}</td>
              <td class="mono" style="font-size:0.75rem;color:var(--muted)">${esc(d.last_seen) || 'Just now'}</td>
              <td style="text-align:right;">
                <button type="button" class="btn btn-success btn-sm" onclick="approveOne(${d.id})">Approve</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="openApproveModal(${d.id})">Review</button>
                <button type="button" class="btn btn-danger btn-sm" onclick="openDeleteModal(${d.id}, true)">Reject</button>
              </td>
            </tr>
          `).join('')
        : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px;">All discovered hosts have been reviewed and approved.</td></tr>';
    }

    async function startQuickScan() {
      const cidr = document.getElementById('scan-target').value;
      const method = document.getElementById('scan-method').value;
      const res = await api('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cidr, method })
      });
      const data = res ? await safeJson(res) : null;
      if (!res || !res.ok) {
        showBanner((data && data.error) || 'Unable to start scan', true);
        return;
      }
      pollStatus();
    }

    async function stopScan() {
      await api('/api/scan/stop', { method: 'POST' });
      pollStatus();
    }

    async function clearScanConsole() {
      await api('/api/scan/clear-logs', { method: 'POST' });
      pollStatus();
    }

    async function createTask() {
      const cidr = document.getElementById('scan-target').value;
      const method = document.getElementById('scan-method').value;
      const name = document.getElementById('sched-name').value;
      const interval_sec = Math.max(5, Number(document.getElementById('sched-iv-val').value)) * Number(document.getElementById('sched-iv-unit').value);
      const res = await api('/api/tasks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, cidr, method, interval_sec })
      });
      const data = res ? await safeJson(res) : null;
      if (!res || !res.ok) {
        showBanner((data && data.error) || 'Failed to schedule task', true);
        return;
      }
      document.getElementById('sched-name').value = '';
      loadTasks();
      showBanner('Scheduled discovery task created');
    }

    async function loadTasks() {
      const res = await api('/api/tasks');
      if (!res || !res.ok) return;
      const tasks = (await safeJson(res)) || [];
      const activeCnt = tasks.filter(t => t.enabled).length;
      document.getElementById('sched-count-pill').textContent = `${activeCnt} active`;
      document.getElementById('hdr-sched-pill').innerHTML = `<span class="dot" style="background:#3b82f6"></span><span>Discovery Scheduler: ${activeCnt} Active</span>`;

      const tbody = document.getElementById('tasks-tbody');
      tbody.innerHTML = tasks.length
        ? tasks.map(t => `
            <tr>
              <td style="font-weight:700;">${esc(t.name)}</td>
              <td class="mono">${esc(t.cidr)}</td>
              <td class="mono" style="text-transform:uppercase;">${esc(t.method)}</td>
              <td class="mono">${fmtDuration(t.interval_sec)}</td>
              <td class="mono">${t.enabled ? `<span style="color:var(--success)">Next in ${fmtDuration(t.remaining_sec)}</span>` : '<span style="color:var(--muted)">Stopped</span>'}</td>
              <td class="mono" style="color:var(--muted);">${esc(t.last_run)}</td>
              <td style="text-align:right;">
                <button type="button" class="btn btn-secondary btn-sm" onclick="toggleTask(${t.id})">${t.enabled ? 'Stop' : 'Start'}</button>
                <button type="button" class="btn btn-secondary btn-sm" onclick="restartTask(${t.id})">Run Now</button>
                <button type="button" class="btn btn-danger btn-sm" onclick="deleteTask(${t.id})">Del</button>
              </td>
            </tr>
          `).join('')
        : '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:18px;">No scheduled tasks configured.</td></tr>';
    }

    async function toggleTask(id) { await api(`/api/tasks/${id}/toggle`, { method: 'POST' }); loadTasks(); }
    async function restartTask(id) {
      const res = await api(`/api/tasks/${id}/restart`, { method: 'POST' });
      const data = res ? await safeJson(res) : null;
      if (!res || !res.ok) showBanner((data && data.error) || 'Busy', true);
      loadTasks();
      pollStatus();
    }
    async function deleteTask(id) { await api(`/api/tasks/${id}`, { method: 'DELETE' }); loadTasks(); }

    let _pollStatusBusy = false;
    async function pollStatus() {
      if (_pollStatusBusy) return;
      _pollStatusBusy = true;
      try {
        const res = await api('/api/scan/status');
        if (!res || !res.ok) return;
        const st = await safeJson(res);
        if (!st) return;

        window._scanIsRunning = Boolean(st.running);
        const pct = st.progress || 0;
        document.getElementById('scan-status-text').textContent = st.message;
        document.getElementById('scan-stage-text').textContent = st.stage;
        document.getElementById('scan-pct-text').textContent = `${pct}%`;
        document.getElementById('scan-progress-bar').style.width = `${pct}%`;
        document.getElementById('scan-btn').disabled = st.running;
        document.getElementById('stop-scan-btn').disabled = !st.running;

        const badge = document.getElementById('active-scan-badge');
        const dot = document.getElementById('active-scan-dot');
        const lbl = document.getElementById('active-scan-label');
        if (st.running) {
          badge.className = 'badge b-approved';
          dot.style.background = '#3b82f6';
          lbl.textContent = 'Scanning';
          if (st.scope_label) document.getElementById('tele-scope').textContent = st.scope_label;
        } else {
          badge.className = 'badge b-offline';
          dot.style.background = '#94a3b8';
          lbl.textContent = 'Idle';
        }
        if (st.found_label) document.getElementById('tele-found').textContent = st.found_label;
        if (typeof st.elapsed_sec === 'number') document.getElementById('tele-elapsed').textContent = `${st.elapsed_sec.toFixed(1)}s`;

        const term = document.getElementById('scan-terminal');
        const html = (st.logs || []).map(l => `<div>${esc(l)}</div>`).join('');
        if (term.innerHTML !== html) {
          term.innerHTML = html;
          term.scrollTop = term.scrollHeight;
        }

        if (window._lastScanSeq !== undefined && st.scan_seq !== window._lastScanSeq) {
          loadAll();
          loadTasks();
        }
        window._lastScanSeq = st.scan_seq;
      } finally {
        _pollStatusBusy = false;
      }
    }

    // =========================================================================
    // HEARTBEAT CONTROLS
    // =========================================================================
    async function saveHeartbeatConfig() {
      const enabled = document.getElementById('hb-enabled').checked;
      const interval_sec = Number(document.getElementById('hb-interval').value);
      await api('/api/heartbeat/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled, interval_sec })
      });
      pollHeartbeat();
    }

    async function triggerHeartbeatNow() {
      const res = await api('/api/heartbeat/now', { method: 'POST' });
      if (res && res.ok) showBanner('Probing tracked IPv4 hosts...');
      pollHeartbeat();
    }

    let _pollHbBusy = false;
    async function pollHeartbeat() {
      if (_pollHbBusy) return;
      _pollHbBusy = true;
      try {
        const res = await api('/api/heartbeat/status');
        if (!res || !res.ok) return;
        const st = await safeJson(res);
        if (!st) return;

        document.getElementById('hb-enabled').checked = st.enabled;
        const sel = document.getElementById('hb-interval');
        if ([...sel.options].some(o => Number(o.value) === st.interval_sec)) {
          sel.value = String(st.interval_sec);
        }
        const btn = document.getElementById('hb-now-btn');
        btn.disabled = st.probing;
        btn.textContent = st.probing ? 'Probing...' : 'Check Online Now';

        const ivLbl = fmtDuration(st.interval_sec);
        const remLbl = st.probing ? 'Probing...' : (st.enabled ? fmtDuration(st.remaining_sec) : 'Paused');
        document.getElementById('hdr-hb-pill').innerHTML = `<span class="dot" style="background:#10b981"></span><span>Heartbeat (${ivLbl}): ${remLbl}</span>`;
        document.getElementById('hb-status-label').textContent = `Next: ${remLbl} · Last: ${st.last_run}`;
        document.getElementById('stat-hb-last').textContent = `Last: ${st.last_run}`;

        if (window._wasHbProbing && !st.probing) loadAll();
        window._wasHbProbing = st.probing;
      } finally {
        _pollHbBusy = false;
      }
    }

    // =========================================================================
    // SYSTEM LOGS
    // =========================================================================
    async function loadLogs() {
      const level = document.getElementById('logs-level-filter').value;
      const res = await api(`/api/logs?level=${encodeURIComponent(level)}`);
      if (!res || !res.ok) return;
      const logs = (await safeJson(res)) || [];
      document.getElementById('badge-logs').textContent = logs.length;
      const tbody = document.getElementById('logs-tbody');
      tbody.innerHTML = logs.length
        ? logs.map(l => `
            <tr>
              <td class="mono" style="color:var(--muted);">${esc(l.created_at)}</td>
              <td><span class="badge ${l.level === 'ERROR' ? 'b-pending' : (l.level === 'WARNING' ? 'b-offline' : 'b-approved')}">${esc(l.level)}</span></td>
              <td class="mono" style="color:var(--muted);">${esc(l.component)}</td>
              <td style="white-space:normal;">${esc(l.message)}</td>
            </tr>
          `).join('')
        : '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px;">No log entries recorded.</td></tr>';
    }

    async function clearLogs() {
      await api('/api/logs/clear', { method: 'POST' });
      loadLogs();
      showBanner('System logs cleared');
    }

    function exportCSV() {
      const headers = ['IPv4 Address', 'Hostname', 'Type', 'Allocation', 'Approval', 'MAC', 'Vendor', 'Online', 'Last Seen', 'Notes'];
      const rows = devices.map(d => [
        d.ip_address, d.hostname, d.device_type, d.allocation_type,
        d.approved ? 'Approved' : 'Not Approved', d.mac_address, d.vendor,
        d.is_online ? 'Yes' : 'No', d.last_seen, d.notes
      ].map(v => `"${String(v || '').replace(/"/g, '""')}"`).join(','));
      const blob = new Blob([[headers.join(','), ...rows].join('\n')], { type: 'text/csv' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'simpleipam-inventory.csv';
      a.click();
    }

    applyTheme(themeMode);
    updateTargetPreview();
    updateMethodPreview();
    loadAll();
    loadTasks();
    loadLogs();
    pollStatus();
    pollHeartbeat();
    setInterval(pollStatus, 2500);
    setInterval(pollHeartbeat, 2500);
  </script>
</body>
</html>
EOF

# ------------------------------------------------------------------------------
# 6. Set Ownership, File Permissions & Configure Systemd Service
# ------------------------------------------------------------------------------
echo "[6/7] Setting permissions and configuring ${SERVICE_NAME}.service..."

chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"
chmod 750 "${APP_DIR}"
chmod 750 "${APP_DIR}/logs"
chmod 640 "${APP_DIR}/app.py"
chmod 640 "${APP_DIR}/templates/"*.html

SHADOW_LINE=""
if [[ "${HAS_SHADOW_GROUP}" == "1" ]]; then
  SHADOW_LINE="SupplementaryGroups=shadow"
fi

cat << EOF > "${SERVICE_FILE}"
[Unit]
Description=SimpleIPAM Web Service (IPv4 Multi-Protocol Management & Discovery)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
${SHADOW_LINE}
LimitNOFILE=65535
KillMode=mixed
TimeoutStopSec=15
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_AUDIT_WRITE
WorkingDirectory=${APP_DIR}
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Environment=IPAM_PORT=${PORT}
Environment=IPAM_PAM_SERVICE=${SERVICE_NAME}
Environment=IPAM_REQUIRE_SUDO=${REQUIRE_SUDO}
ExecStart=${PY_BIN} ${APP_DIR}/app.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# ------------------------------------------------------------------------------
# 7. Optional Firewall Rule & Start Service with Health Check
# ------------------------------------------------------------------------------
echo "[7/7] Enabling and starting ${SERVICE_NAME}.service..."

if [[ "${OPEN_FIREWALL}" == "1" ]]; then
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
    echo "      Opened TCP port ${PORT} in UFW."
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    firewall-cmd --permanent --add-port="${PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    echo "      Opened TCP port ${PORT} in firewalld."
  fi
fi

LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
if [[ -z "${LAN_IP}" ]]; then
  LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
[[ -z "${LAN_IP}" ]] && LAN_IP="127.0.0.1"

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
  systemctl restart "${SERVICE_NAME}.service"

  HEALTH_OK="0"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if "${PY_BIN}" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${PORT}/api/health', timeout=2)" >/dev/null 2>&1; then
      HEALTH_OK="1"
      break
    fi
    sleep 0.5
  done

  echo ""
  echo "======================================================================"
  if [[ "${HEALTH_OK}" == "1" ]]; then
    echo "  SimpleIPAM is installed and verified healthy!"
  else
    echo "  SimpleIPAM service started (check logs if port ${PORT} is busy)."
  fi
  echo "  Local URL  : http://127.0.0.1:${PORT}"
  echo "  LAN URL    : http://${LAN_IP}:${PORT}"
  echo "  Login      : Sign in with your local Linux user account"
  echo "  App Dir    : ${APP_DIR}"
  echo "  Log File   : ${APP_DIR}/logs/simpleipam.log"
  echo "  Service    : systemctl status ${SERVICE_NAME}"
  echo "======================================================================"
  echo ""
else
  echo ""
  echo "======================================================================"
  echo "  SimpleIPAM files installed to ${APP_DIR} (systemd not active)."
  echo "  Start manually:"
  echo "    sudo -u ${APP_USER} IPAM_PORT=${PORT} ${PY_BIN} ${APP_DIR}/app.py"
  echo "======================================================================"
  echo ""
fi