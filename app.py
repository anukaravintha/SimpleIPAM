#!/usr/bin/env python3
"""
SimpleIPAM — Production Backend
Provides Linux PAM authentication, SQLite WAL storage, multi-protocol Nmap
discovery, single-IP protocol/port probing, 15-minute host reachability
heartbeat monitoring, scheduled scans, and diagnostic logging.
"""

import ctypes
import ctypes.util
import functools
import grp
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import pwd
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_ASSET_DIR = os.path.join(BASE_DIR, "app")
DATA_DIR = os.path.abspath(os.environ.get("IPAM_DATA_DIR", os.path.join(BASE_DIR, "data")))
DB_PATH = os.path.join(DATA_DIR, "simpleipam.db")
LOG_DIR = os.path.join(DATA_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "simpleipam.log")
SECRET_FILE = os.path.join(DATA_DIR, ".secret_key")

PORT = int(os.environ.get("IPAM_PORT", "5050"))
PAM_SERVICE = os.environ.get("IPAM_PAM_SERVICE", "simpleipam")
REQUIRE_SUDO = os.environ.get("IPAM_REQUIRE_SUDO", "0") == "1"

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)


def load_or_create_secret_key():
    try:
        if os.path.exists(SECRET_FILE):
            with open(SECRET_FILE, "r", encoding="utf-8") as fh:
                val = fh.read().strip()
                if len(val) >= 32:
                    return val
        val = secrets.token_hex(32)
        with open(SECRET_FILE, "w", encoding="utf-8") as fh:
            fh.write(val)
        os.chmod(SECRET_FILE, 0o600)
        return val
    except Exception:
        return secrets.token_hex(32)


app = Flask(
    __name__,
    template_folder=os.path.join(APP_ASSET_DIR, "templates"),
    static_folder=os.path.join(APP_ASSET_DIR, "static"),
)
app.secret_key = load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Rotating file logger
file_logger = logging.getLogger("simpleipam")
file_logger.setLevel(logging.INFO)
if not file_logger.handlers:
    handler = RotatingFileHandler(LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    file_logger.addHandler(handler)

log_insert_counter = 0
log_counter_lock = threading.Lock()


@contextmanager
def get_db():
    """Open a WAL-mode SQLite connection and guarantee fd closure on exit."""
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def record_app_log(level, component, message):
    """Persist diagnostic log entry outside active write transactions."""
    global log_insert_counter
    lvl = str(level or "INFO").upper()
    comp = str(component or "system")
    msg = str(message or "")
    ts = now_str()

    try:
        if lvl == "ERROR":
            file_logger.error("[%s] %s", comp, msg)
        elif lvl == "WARNING":
            file_logger.warning("[%s] %s", comp, msg)
        else:
            file_logger.info("[%s] %s", comp, msg)
    except Exception:
        pass

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO system_logs (created_at, level, component, message) VALUES (?, ?, ?, ?)",
                (ts, lvl, comp, msg),
            )
            with log_counter_lock:
                log_insert_counter += 1
                should_prune = (log_insert_counter % 25) == 0
            if should_prune:
                conn.execute(
                    """
                    DELETE FROM system_logs
                    WHERE id NOT IN (
                        SELECT id FROM system_logs ORDER BY id DESC LIMIT 500
                    )
                    """
                )
    except Exception:
        pass


def table_has_column(conn, table_name, column_name):
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return any(r["name"] == column_name for r in rows)


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                hostname TEXT DEFAULT '',
                mac_address TEXT DEFAULT '',
                vendor TEXT DEFAULT '',
                device_type TEXT DEFAULT 'VM',
                allocation_type TEXT DEFAULT 'Static',
                approved INTEGER DEFAULT 1,
                is_online INTEGER DEFAULT 0,
                last_seen TEXT DEFAULT '',
                last_probed TEXT DEFAULT '',
                host_username TEXT DEFAULT '',
                host_password TEXT DEFAULT '',
                services_json TEXT DEFAULT '[]',
                notes TEXT DEFAULT '',
                created_at TEXT DEFAULT ''
            )
            """
        )
        upgrade_cols = [
            ("last_probed", "TEXT DEFAULT ''"),
            ("host_username", "TEXT DEFAULT ''"),
            ("host_password", "TEXT DEFAULT ''"),
            ("services_json", "TEXT DEFAULT '[]'"),
            ("notes", "TEXT DEFAULT ''"),
            ("created_at", "TEXT DEFAULT ''"),
        ]
        for col_name, col_def in upgrade_cols:
            if not table_has_column(conn, "devices", col_name):
                conn.execute(f"ALTER TABLE devices ADD COLUMN {col_name} {col_def}")
        conn.execute(
            "UPDATE devices SET created_at = COALESCE(NULLIF(last_seen, ''), '') WHERE created_at IS NULL OR created_at = ''"
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scheduled_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                cidr TEXT NOT NULL,
                method TEXT DEFAULT 'normal',
                interval_sec INTEGER DEFAULT 300,
                remaining_sec INTEGER DEFAULT 300,
                enabled INTEGER DEFAULT 1,
                last_run TEXT DEFAULT 'Never',
                run_count INTEGER DEFAULT 0
            )
            """
        )
        if not table_has_column(conn, "scheduled_tasks", "remaining_sec"):
            conn.execute("ALTER TABLE scheduled_tasks ADD COLUMN remaining_sec INTEGER DEFAULT 300")
        conn.execute(
            "UPDATE scheduled_tasks SET remaining_sec = interval_sec WHERE remaining_sec IS NULL"
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ignored_hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                hostname TEXT DEFAULT '',
                mac_address TEXT DEFAULT '',
                ignored_at TEXT DEFAULT ''
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS system_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                level TEXT NOT NULL,
                component TEXT NOT NULL,
                message TEXT NOT NULL
            )
            """
        )


# ------------------------------------------------------------------------------
# Linux PAM Authentication via ctypes
# ------------------------------------------------------------------------------
class PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class PamResponse(ctypes.Structure):
    # Use c_void_p so raw heap pointers allocated by libc.strdup() are handed
    # directly to libpam without Python copying them into immutable bytes buffers.
    _fields_ = [("resp", ctypes.c_void_p), ("resp_retcode", ctypes.c_int)]


PAM_CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(PamMessage)),
    ctypes.POINTER(ctypes.POINTER(PamResponse)),
    ctypes.c_void_p,
)


class PamConv(ctypes.Structure):
    _fields_ = [("conv", PAM_CONV_FUNC), ("appdata_ptr", ctypes.c_void_p)]


def authenticate_pam(username, password):
    """Authenticate a local Linux user account (UID >= 1000) via libpam."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return False, "Username and password are required."

    try:
        pw_rec = pwd.getpwnam(clean_user)
    except KeyError:
        return False, "Invalid Linux username or password."

    if pw_rec.pw_uid < 1000:
        return False, "System service accounts (UID < 1000) are not permitted."

    if REQUIRE_SUDO:
        has_sudo = False
        for grp_name in ("sudo", "wheel"):
            try:
                g = grp.getgrnam(grp_name)
                if pw_rec.pw_gid == g.gr_gid or clean_user in g.gr_mem:
                    has_sudo = True
                    break
            except KeyError:
                continue
        if not has_sudo:
            return False, "User must be a member of the sudo or wheel group."

    libpam_path = ctypes.util.find_library("pam") or "libpam.so.0"
    libc_path = ctypes.util.find_library("c") or "libc.so.6"
    try:
        libpam = ctypes.CDLL(libpam_path)
        libc = ctypes.CDLL(libc_path)
    except OSError as exc:
        return False, f"PAM library unavailable on host: {exc}"

    libc.calloc.restype = ctypes.c_void_p
    libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
    libc.strdup.restype = ctypes.c_void_p
    libc.strdup.argtypes = [ctypes.c_char_p]
    libc.free.restype = None
    libc.free.argtypes = [ctypes.c_void_p]

    pam_start = libpam.pam_start
    pam_start.restype = ctypes.c_int
    pam_start.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(PamConv),
        ctypes.POINTER(ctypes.c_void_p),
    ]

    pam_authenticate = libpam.pam_authenticate
    pam_authenticate.restype = ctypes.c_int
    pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]

    pam_acct_mgmt = libpam.pam_acct_mgmt
    pam_acct_mgmt.restype = ctypes.c_int
    pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]

    pam_end = libpam.pam_end
    pam_end.restype = ctypes.c_int
    pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]

    pw_bytes = password.encode("utf-8")

    @PAM_CONV_FUNC
    def my_conv(n_messages, messages, p_response, app_data):
        if n_messages <= 0:
            return 1
        addr = libc.calloc(n_messages, ctypes.sizeof(PamResponse))
        if not addr:
            return 5  # PAM_BUF_ERR
        resp_array = ctypes.cast(addr, ctypes.POINTER(PamResponse))
        for i in range(n_messages):
            style = messages[i].contents.msg_style
            if style in (1, 2):  # PAM_PROMPT_ECHO_OFF / PAM_PROMPT_ECHO_ON
                dup_ptr = libc.strdup(pw_bytes)
                if not dup_ptr:
                    for j in range(i):
                        if resp_array[j].resp:
                            libc.free(resp_array[j].resp)
                    libc.free(addr)
                    return 5  # PAM_BUF_ERR
                resp_array[i].resp = dup_ptr
                resp_array[i].resp_retcode = 0
        p_response[0] = resp_array
        return 0

    conv = PamConv(my_conv, None)
    handle = ctypes.c_void_p()
    rc = pam_start(
        PAM_SERVICE.encode("utf-8"),
        clean_user.encode("utf-8"),
        ctypes.byref(conv),
        ctypes.byref(handle),
    )
    if rc != 0:
        return False, f"PAM initialization failed (code {rc})."

    try:
        auth_rc = pam_authenticate(handle, 0)
        if auth_rc != 0:
            return False, "Invalid Linux username or password."
        acct_rc = pam_acct_mgmt(handle, 0)
        if acct_rc != 0:
            return False, "Linux account is expired or locked."
        return True, "Authenticated"
    finally:
        pam_end(handle, 0)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login_page"))
        return fn(*args, **kwargs)

    return wrapper


def detect_default_subnet():
    """Return a useful scan scope from the active IPv4 route/interface.

    The scanner deliberately limits a single job to /20. If the routed
    interface belongs to a larger network, select the /20 slice containing
    the interface address rather than silently inventing a /24 from octets.
    """
    candidates = []
    try:
        route = subprocess.check_output(
            ["ip", "-4", "route", "get", "1.1.1.1"], text=True, timeout=3
        )
        dev_match = re.search(r"\bdev\s+(\S+)", route)
        if dev_match:
            candidates.append(["ip", "-4", "-o", "addr", "show", "dev", dev_match.group(1), "scope", "global"])
    except Exception:
        pass
    candidates.append(["ip", "-4", "-o", "addr", "show", "scope", "global"])

    for command in candidates:
        try:
            out = subprocess.check_output(command, text=True, timeout=3)
            for line in out.splitlines():
                match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
                if not match:
                    continue
                interface = ipaddress.ip_interface(match.group(1))
                network = interface.network
                if network.prefixlen < 20:
                    network = ipaddress.ip_network(f"{interface.ip}/20", strict=False)
                return str(network)
        except Exception:
            continue
    return "192.168.1.0/24"


# ------------------------------------------------------------------------------
# Target Parsing, Nmap Scanner & Single-IP Service Probe
# ------------------------------------------------------------------------------
scan_lock = threading.RLock()
active_proc = None
cancel_requested = False
scan_seq_counter = 0
scan_state = {
    "running": False,
    "message": "Idle — Ready for On-Demand Scan or Scheduled Task execution",
    "stage": "Protocols: Idle",
    "progress": 0,
    "scope_label": "—",
    "found_label": "0 / 0",
    "elapsed_sec": 0.0,
    "logs": ["[READY] SimpleIPAM discovery engine initialized."],
}

heartbeat_lock = threading.Lock()
heartbeat_state = {
    "enabled": True,
    "interval_sec": 900,
    "remaining_sec": 900,
    "last_run": "Never",
    "probing": False,
}


def append_scan_log(line):
    ts = datetime.now().strftime("%H:%M:%S")
    entry = f"[{ts}] {line}"
    with scan_lock:
        scan_state["logs"].append(entry)
        if len(scan_state["logs"]) > 90:
            scan_state["logs"] = scan_state["logs"][-90:]


def parse_scan_target(raw):
    val = (raw or "").strip()
    if not val:
        raise ValueError("Target host, range, or subnet is required.")
    if ":" in val:
        raise ValueError("IPv6 targets are not supported; enter an IPv4 target.")

    # Single IPv4
    if "/" not in val and "-" not in val:
        ip_obj = ipaddress.ip_address(val)
        if not isinstance(ip_obj, ipaddress.IPv4Address):
            raise ValueError("Only IPv4 addresses are supported.")
        s = str(ip_obj)
        return s, s, 1

    # IPv4 range: 192.168.1.10-50 or 192.168.1.10-192.168.1.50
    if "-" in val and "/" not in val:
        parts = [p.strip() for p in val.split("-", 1)]
        start_ip = ipaddress.ip_address(parts[0])
        if not isinstance(start_ip, ipaddress.IPv4Address):
            raise ValueError("Only IPv4 ranges are supported.")
        if re.fullmatch(r"\d{1,3}", parts[1]):
            end_oct = int(parts[1])
            if end_oct < 0 or end_oct > 255:
                raise ValueError("Invalid range end octet.")
            octs = str(start_ip).split(".")
            end_ip = ipaddress.ip_address(f"{octs[0]}.{octs[1]}.{octs[2]}.{end_oct}")
        else:
            end_ip = ipaddress.ip_address(parts[1])
            if not isinstance(end_ip, ipaddress.IPv4Address):
                raise ValueError("Only IPv4 ranges are supported.")
        if int(end_ip) < int(start_ip):
            raise ValueError("Range end IP must be >= start IP.")
        count = (int(end_ip) - int(start_ip)) + 1
        if count > 4096:
            raise ValueError("Range cannot exceed 4,096 IPv4 addresses.")
        s_octs = str(start_ip).split(".")
        e_octs = str(end_ip).split(".")
        if s_octs[:3] == e_octs[:3]:
            nmap_spec = f"{s_octs[0]}.{s_octs[1]}.{s_octs[2]}.{s_octs[3]}-{e_octs[3]}"
        else:
            nmap_spec = f"{start_ip}-{end_ip}"
        return f"{start_ip}-{end_ip}", nmap_spec, count

    # CIDR subnet
    net = ipaddress.ip_network(val, strict=False)
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 subnets are supported.")
    if net.prefixlen < 20:
        raise ValueError("Subnets larger than /20 are restricted to protect scan performance.")
    count = net.num_addresses if net.prefixlen >= 31 else max(1, net.num_addresses - 2)
    return str(net), str(net), count


def expand_target_ips(target_spec, max_hosts=512):
    if "/" in target_spec:
        net = ipaddress.ip_network(target_spec, strict=False)
        hosts = list(net.hosts()) if net.prefixlen < 31 else list(net)
        return [str(ip) for ip in hosts[:max_hosts]]
    if "-" in target_spec:
        a, b = target_spec.split("-", 1)
        start_i = int(ipaddress.ip_address(a.strip()))
        end_i = int(ipaddress.ip_address(b.strip()))
        return [str(ipaddress.IPv4Address(i)) for i in range(start_i, min(end_i + 1, start_i + max_hosts))]
    return [str(ipaddress.ip_address(target_spec.strip()))]


def resolve_hostname_fast(ip_str):
    try:
        name, _, _ = socket.gethostbyaddr(ip_str)
        return name
    except Exception:
        return ""


def is_nmap_privilege_error(stderr_text):
    low = (stderr_text or "").lower()
    return any(
        tok in low
        for tok in (
            "requires root",
            "privileged",
            "operation not permitted",
            "dnet: failed to open device",
            "socket troubles",
        )
    )


def build_nmap_cmd(nmap_target, method, force_unprivileged=False):
    m = (method or "normal").lower()
    base = ["nmap", "-n", "-oX", "-"]
    if force_unprivileged:
        base.append("--unprivileged")

    if m == "light":
        return base + [
            "-sn",
            "-PR",
            "-PE",
            "-PP",
            "-PS22,80,443,445,3389",
            "-PA80,443",
            "--host-timeout",
            "10s",
            nmap_target,
        ]
    if m == "heavy":
        syn_flag = "-sT" if force_unprivileged else "-sS"
        extra = [] if force_unprivileged else ["-sU"]
        ports = (
            "T:1-65535,U:53,67,68,69,123,137,161,500,514,1900,4500,5353,51820"
            if not force_unprivileged
            else "1-65535"
        )
        return base + [
            syn_flag,
            *extra,
            "-p",
            ports,
            "-sV",
            "--version-intensity",
            "5",
            "-PR",
            "-PE",
            "-PS22,80,443,445,3389",
            "-PA80,443",
            "--host-timeout",
            "25s",
            nmap_target,
        ]
    # normal
    syn_flag = "-sT" if force_unprivileged else "-sS"
    extra = [] if force_unprivileged else ["-sU"]
    ports = (
        "T:21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1883,3306,3389,5050,5432,5900,8006,8080,8443,9090,9100,"
        "U:53,67,123,137,161,500,1900,5353,51820"
        if not force_unprivileged
        else "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1883,3306,3389,5050,5432,5900,8006,8080,8443,9090,9100"
    )
    return base + [
        syn_flag,
        *extra,
        "-p",
        ports,
        "-sV",
        "--version-light",
        "-PR",
        "-PE",
        "-PS22,80,443,445,3389",
        "-PA80,443",
        "--host-timeout",
        "15s",
        nmap_target,
    ]


def run_managed_nmap(cmd, timeout_sec, register_as_active=True):
    """Run nmap with guaranteed kill(), pipe cleanup, and timeout protection."""
    global active_proc
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        raise RuntimeError(f"Unable to execute nmap ({exc})") from exc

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


def parse_nmap_discovery_xml(xml_str):
    results = []
    if not xml_str or "<nmaprun" not in xml_str:
        return results
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return results

    for host in root.findall("host"):
        status_el = host.find("status")
        if status_el is None or status_el.get("state") != "up":
            continue
        reason = status_el.get("reason", "")
        ip_addr = ""
        mac_addr = ""
        vendor = ""
        for addr in host.findall("address"):
            atype = addr.get("addrtype", "")
            if atype == "ipv4":
                ip_addr = addr.get("addr", "")
            elif atype == "mac":
                mac_addr = addr.get("addr", "").upper()
                vendor = addr.get("vendor", "")
        if not ip_addr:
            continue

        hostname = ""
        hn_el = host.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.get("name", "")
        if not hostname:
            hostname = resolve_hostname_fast(ip_addr)

        services = []
        reason_low = reason.lower()
        if mac_addr or "arp" in reason_low:
            services.append(
                {
                    "port": 0,
                    "proto": "ARP",
                    "name": "ARP (L2 MAC)",
                    "banner": f"Layer-2 ARP Reply ({mac_addr or reason})",
                    "state": "open",
                    "custom": False,
                }
            )
        if "echo-reply" in reason_low or "timestamp-reply" in reason_low:
            services.append(
                {
                    "port": 0,
                    "proto": "ICMP",
                    "name": "PING (ICMP)",
                    "banner": f"Host reachable ({reason or 'icmp-echo'})",
                    "state": "open",
                    "custom": False,
                }
            )
        elif reason_low and reason_low not in ("user-set", "unknown") and not services:
            services.append(
                {
                    "port": 0,
                    "proto": "DISCOVERY",
                    "name": "HOST REACHABILITY",
                    "banner": f"Host responded to discovery probe ({reason})",
                    "state": "open",
                    "custom": False,
                }
            )

        for port_el in host.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") not in ("open", "open|filtered"):
                continue
            proto = (port_el.get("protocol") or "tcp").upper()
            port_id = int(port_el.get("portid") or 0)
            svc_el = port_el.find("service")
            svc_name = (svc_el.get("name") if svc_el is not None else "") or f"{proto}-{port_id}"
            product = (svc_el.get("product") if svc_el is not None else "") or ""
            version = (svc_el.get("version") if svc_el is not None else "") or ""
            banner = " ".join(x for x in (product, version) if x).strip() or f"{proto}/{port_id} {state_el.get('state')}"
            services.append(
                {
                    "port": port_id,
                    "proto": proto,
                    "name": svc_name.upper(),
                    "banner": banner,
                    "state": state_el.get("state", "open"),
                    "custom": False,
                }
            )

        results.append(
            {
                "ip": ip_addr,
                "mac": mac_addr,
                "vendor": vendor,
                "hostname": hostname,
                "reason": reason,
                "services": services,
            }
        )
    return results


def ping_sweep_fallback(target_spec):
    # parse_scan_target() caps a single scan at 4,096 addresses.
    ips = expand_target_ips(target_spec, max_hosts=4096)
    live = []
    has_ping = bool(shutil.which("ping"))

    def probe_one(ip_str):
        with scan_lock:
            if cancel_requested:
                return None
        if has_ping:
            try:
                res = subprocess.run(
                    ["ping", "-c", "1", "-W", "1", ip_str],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
            except (OSError, subprocess.TimeoutExpired):
                res = None
            if res is not None and res.returncode == 0:
                return {
                    "ip": ip_str,
                    "mac": "",
                    "vendor": "",
                    "hostname": resolve_hostname_fast(ip_str),
                    "reason": "echo-reply",
                    "services": [
                        {
                            "port": 0,
                            "proto": "ICMP",
                            "name": "PING (ICMP)",
                            "banner": "ICMP Echo Reply",
                            "state": "open",
                            "custom": False,
                        }
                    ],
                }
        for port in (22, 80, 443, 445, 3389):
            try:
                with socket.create_connection((ip_str, port), timeout=0.35):
                    return {
                        "ip": ip_str,
                        "mac": "",
                        "vendor": "",
                        "hostname": resolve_hostname_fast(ip_str),
                        "reason": f"tcp-syn-{port}",
                        "services": [
                            {
                                "port": port,
                                "proto": "TCP",
                                "name": f"TCP-{port}",
                                "banner": f"TCP Connect Port {port} Open",
                                "state": "open",
                                "custom": False,
                            }
                        ],
                    }
            except Exception:
                continue
        return None

    with ThreadPoolExecutor(max_workers=32) as pool:
        for item in pool.map(probe_one, ips):
            if item:
                live.append(item)
    return live


def merge_services_preserving_custom(existing_json, detected_list):
    try:
        existing = json.loads(existing_json or "[]")
        if not isinstance(existing, list):
            existing = []
    except Exception:
        existing = []
    manual_custom = [
        s
        for s in existing
        if isinstance(s, dict)
        and s.get("custom")
        and not any(
            d.get("port") == s.get("port") and d.get("proto") == s.get("proto")
            for d in detected_list
        )
    ]
    return json.dumps(list(detected_list) + manual_custom)


def _execute_scan_worker(scan_seq, norm_target, nmap_target, total_hosts, method, source, task_id=None):
    global cancel_requested
    start_ts = time.time()
    method_upper = method.upper()

    try:
        with scan_lock:
            scan_state["stage"] = "Phase 1/2: ARP (-PR) + ICMP Echo + Multi-Probe Host Discovery..."
            scan_state["progress"] = 20

        discovered = []
        if shutil.which("nmap"):
            try:
                cmd = build_nmap_cmd(nmap_target, method, force_unprivileged=False)
                rc, xml_out, stderr_out = run_managed_nmap(cmd, timeout_sec=180, register_as_active=True)
                if rc != 0 and is_nmap_privilege_error(stderr_out):
                    append_scan_log("[FALLBACK] Switching to unprivileged TCP SYN/Connect discovery...")
                    cmd2 = build_nmap_cmd(nmap_target, method, force_unprivileged=True)
                    _, xml_out, _ = run_managed_nmap(cmd2, timeout_sec=180, register_as_active=True)
                discovered = parse_nmap_discovery_xml(xml_out)
            except Exception as nmap_exc:
                with scan_lock:
                    was_cancelled = cancel_requested
                if not was_cancelled:
                    append_scan_log(f"[FALLBACK] {nmap_exc}; using built-in ICMP/TCP sweep...")
                    discovered = ping_sweep_fallback(norm_target)
        else:
            append_scan_log("[FALLBACK] nmap binary not found; using parallel ICMP/TCP sweep...")
            discovered = ping_sweep_fallback(norm_target)

        with scan_lock:
            if cancel_requested:
                scan_state["running"] = False
                scan_state["progress"] = 0
                scan_state["stage"] = "Protocols: Idle"
                scan_state["message"] = f"Scan on {norm_target} aborted by user."
                append_scan_log(f"[STOPPED] Scan on {norm_target} aborted.")
                return
            scan_state["stage"] = "Phase 2/2: Synchronizing SQLite Inventory & Pending Approval Queue..."
            scan_state["progress"] = 85

        ts = now_str()
        new_count = 0
        updated_count = 0
        skipped_ignored = 0

        with get_db() as conn:
            ignored_rows = conn.execute("SELECT ip_address FROM ignored_hosts").fetchall()
            ignored_set = {r["ip_address"] for r in ignored_rows}

            for host in discovered:
                with scan_lock:
                    if cancel_requested:
                        raise RuntimeError("Scan cancelled by user during inventory synchronization.")
                ip_str = host["ip"]
                existing = conn.execute("SELECT * FROM devices WHERE ip_address = ?", (ip_str,)).fetchone()
                merged_svcs = merge_services_preserving_custom(
                    existing["services_json"] if existing else "[]",
                    host.get("services", []),
                )
                if existing:
                    hn = existing["hostname"] or host.get("hostname", "")
                    mac = host.get("mac") or existing["mac_address"]
                    vend = host.get("vendor") or existing["vendor"]
                    conn.execute(
                        """
                        UPDATE devices
                        SET is_online = 1, last_seen = ?, last_probed = ?,
                            hostname = ?, mac_address = ?, vendor = ?, services_json = ?
                        WHERE id = ?
                        """,
                        (ts, ts, hn, mac, vend, merged_svcs, existing["id"]),
                    )
                    updated_count += 1
                else:
                    if ip_str in ignored_set:
                        skipped_ignored += 1
                        continue
                    conn.execute(
                        """
                        INSERT INTO devices (
                            ip_address, hostname, mac_address, vendor,
                            device_type, allocation_type, approved, is_online,
                            last_seen, last_probed, services_json, notes, created_at
                        ) VALUES (?, ?, ?, ?, 'Unknown', 'Discovered', 0, 1, ?, ?, ?, ?, ?)
                        """,
                        (
                            ip_str,
                            host.get("hostname", ""),
                            host.get("mac", ""),
                            host.get("vendor", ""),
                            ts,
                            ts,
                            merged_svcs,
                            f"Auto-discovered via {source} ({method_upper})",
                            ts,
                        ),
                    )
                    new_count += 1
                    append_scan_log(f"[DISCOVERED] {ip_str} ({host.get('hostname') or 'unnamed'}) -> Pending Approval")

            if task_id is not None:
                conn.execute(
                    "UPDATE scheduled_tasks SET last_run = ?, run_count = run_count + 1 WHERE id = ?",
                    (ts, task_id),
                )

        elapsed = round(time.time() - start_ts, 1)
        total_live = len(discovered)
        summary_msg = (
            f"Completed {source} on {norm_target} in {elapsed}s: "
            f"{total_live} live ({new_count} new pending approval, {updated_count} updated)."
        )
        with scan_lock:
            if scan_state.get("seq") == scan_seq:
                scan_state["running"] = False
                scan_state["progress"] = 100
                scan_state["stage"] = "Protocols: Idle"
                scan_state["found_label"] = f"{total_live} / {new_count} new"
                scan_state["elapsed_sec"] = elapsed
                scan_state["message"] = summary_msg

        if skipped_ignored:
            append_scan_log(f"[IGNORED] Skipped {skipped_ignored} IP(s) in Ignored list.")
        append_scan_log(f"[COMPLETE] {summary_msg}")
        record_app_log("INFO", "scanner", summary_msg)
    except Exception as exc:
        elapsed = round(time.time() - start_ts, 1)
        with scan_lock:
            was_cancelled = cancel_requested
            scan_state["running"] = False
            scan_state["progress"] = 0
            scan_state["stage"] = "Protocols: Idle" if was_cancelled else "Protocols: Error"
            scan_state["elapsed_sec"] = elapsed
            if was_cancelled:
                scan_state["message"] = f"Scan on {norm_target} aborted by user."
            else:
                scan_state["message"] = f"Scan error on {norm_target}: {exc}"
        if was_cancelled:
            append_scan_log(f"[STOPPED] Scan on {norm_target} aborted by user.")
        else:
            err_msg = f"Scan error on {norm_target}: {exc}"
            append_scan_log(f"[ERROR] {err_msg}")
            record_app_log("ERROR", "scanner", err_msg)


def start_background_scan(raw_target, method="normal", source="Quick Scan", task_id=None):
    global cancel_requested, scan_seq_counter
    norm_target, nmap_target, count = parse_scan_target(raw_target)
    m = (method or "normal").lower()
    if m not in ("light", "normal", "heavy"):
        m = "normal"

    with scan_lock:
        if scan_state["running"]:
            raise RuntimeError("A discovery scan is already running.")
        cancel_requested = False
        scan_seq_counter += 1
        seq = scan_seq_counter
        scan_state["seq"] = seq
        scan_state["running"] = True
        scan_state["progress"] = 5
        scan_state["scope_label"] = f"{count} {'Host' if count == 1 else 'IPs'}"
        scan_state["found_label"] = "0 / 0"
        scan_state["elapsed_sec"] = 0.0
        scan_state["stage"] = "Initializing probes..."
        scan_state["message"] = f"Running {source} ({m.upper()}) on {norm_target}..."

    append_scan_log(f"[START] {source}: target={norm_target} ({count} IPv4) method={m.upper()}")
    record_app_log("INFO", "scanner", f"Started {source} ({m.upper()}) on {norm_target}.")

    t = threading.Thread(
        target=_execute_scan_worker,
        args=(seq, norm_target, nmap_target, count, m, source, task_id),
        daemon=True,
    )
    t.start()
    return norm_target


def normalize_custom_ports(raw_ports):
    """Validate Nmap-style TCP/UDP custom port groups and normalize them."""
    raw = str(raw_ports or "").strip().upper().replace(" ", "")
    if not raw:
        raise ValueError("Enter at least one TCP or UDP port/range.")

    groups = {"T": [], "U": []}
    current_proto = "T"
    for token in raw.split(","):
        if not token:
            raise ValueError("Invalid custom port list: empty port entry.")
        if len(token) >= 2 and token[0] in ("T", "U") and token[1] == ":":
            current_proto = token[0]
            token = token[2:]
        if not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", token):
            raise ValueError(f"Invalid custom port entry: {token}.")
        parts = token.split("-", 1)
        first = int(parts[0])
        last = int(parts[-1])
        if not (1 <= first <= 65535 and 1 <= last <= 65535) or first > last:
            raise ValueError(f"Port range must be between 1 and 65535: {token}.")
        groups[current_proto].append(token)

    normalized = []
    for proto in ("T", "U"):
        if groups[proto]:
            normalized.append(f"{proto}:{','.join(groups[proto])}")
    return ",".join(normalized), bool(groups["T"]), bool(groups["U"])


def probe_single_host(ip_str, mode="normal", custom_ports=""):
    m = (mode or "normal").lower()
    if m == "custom":
        port_spec, has_tcp, has_udp = normalize_custom_ports(custom_ports)
    else:
        port_spec, has_tcp, has_udp = "", True, False

    if not shutil.which("nmap") and m == "custom":
        raise RuntimeError("Nmap is required for custom port scans. Install Nmap to use this feature.")

    if shutil.which("nmap"):
        if m == "custom":
            scan_flags = []
            if has_tcp:
                scan_flags.append("-sS")
            if has_udp:
                scan_flags.append("-sU")
            cmd = ["nmap", "-n", "-oX", "-", *scan_flags, "-p", port_spec,
                   "-sV", "-Pn", "--host-timeout", "20s", ip_str]
        elif m == "heavy":
            cmd = build_nmap_cmd(ip_str, "heavy", force_unprivileged=False)
        else:
            cmd = build_nmap_cmd(ip_str, "normal", force_unprivileged=False)

        rc, xml_out, stderr_out = run_managed_nmap(cmd, timeout_sec=90, register_as_active=False)
        if rc != 0:
            if is_nmap_privilege_error(stderr_out):
                if m == "custom":
                    if has_udp:
                        raise RuntimeError("This host cannot perform privileged UDP scans. Grant CAP_NET_RAW to the service or use TCP-only custom ports.")
                    fallback_cmd = ["nmap", "-n", "-oX", "-", "--unprivileged", "-sT",
                                    "-p", port_spec, "-sV", "-Pn", "--host-timeout", "20s", ip_str]
                else:
                    fallback_cmd = ["nmap", "-n", "-oX", "-", "--unprivileged", "-sT",
                                    "-sV", "-Pn", "--host-timeout", "20s", ip_str]
                _, xml_out, _ = run_managed_nmap(fallback_cmd, timeout_sec=90, register_as_active=False)
            elif m == "custom":
                raise RuntimeError(f"Nmap custom scan failed: {(stderr_out or 'unknown Nmap error').strip()}")
        parsed = parse_nmap_discovery_xml(xml_out)
        if parsed:
            detected_services = parsed[0].get("services", [])
            if detected_services:
                return detected_services
            # Nmap -Pn can report a host as "up" without finding an open
            # port. Confirm reachability with real ICMP/TCP probes instead
            # of marking the device offline solely because no service opened.
        if m == "custom":
            return []

    fb = ping_sweep_fallback(ip_str)
    if fb:
        return fb[0].get("services", [])
    return []

# ------------------------------------------------------------------------------
# Background Scheduler & 15-Minute Host Reachability Heartbeat Workers
# ------------------------------------------------------------------------------
def scheduler_worker():
    while True:
        time.sleep(2)
        try:
            due_task = None
            with get_db() as conn:
                rows = conn.execute(
                    "SELECT * FROM scheduled_tasks WHERE enabled = 1 ORDER BY id ASC"
                ).fetchall()
                for r in rows:
                    rem = r["remaining_sec"] if r["remaining_sec"] is not None else r["interval_sec"]
                    if rem > 2:
                        conn.execute(
                            "UPDATE scheduled_tasks SET remaining_sec = ? WHERE id = ?",
                            (rem - 2, r["id"]),
                        )
                    elif due_task is None:
                        with scan_lock:
                            busy = scan_state["running"]
                        if not busy:
                            conn.execute(
                                "UPDATE scheduled_tasks SET remaining_sec = ? WHERE id = ?",
                                (r["interval_sec"], r["id"]),
                            )
                            due_task = dict(r)
            if due_task:
                try:
                    start_background_scan(
                        due_task["cidr"],
                        due_task["method"],
                        source=f"Scheduled: {due_task['name']}",
                        task_id=due_task["id"],
                    )
                except Exception as exc:
                    record_app_log("WARNING", "scheduler", f"Scheduled task '{due_task['name']}' skipped: {exc}")
        except Exception:
            pass


def run_heartbeat_probe_cycle():
    with heartbeat_lock:
        if heartbeat_state["probing"]:
            return
        heartbeat_state["probing"] = True

    try:
        with get_db() as conn:
            rows = conn.execute("SELECT id, ip_address, services_json FROM devices").fetchall()
            targets = [(r["id"], r["ip_address"], r["services_json"] or "[]") for r in rows]

        has_ping = bool(shutil.which("ping"))

        def check_host(item):
            dev_id, ip_str, services_json = item
            online = 0
            if has_ping:
                try:
                    res = subprocess.run(
                        ["ping", "-c", "1", "-W", "1", ip_str],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=2,
                    )
                    online = int(res.returncode == 0)
                except (OSError, subprocess.TimeoutExpired):
                    online = 0
            if not online:
                known_tcp_ports = []
                try:
                    known_services = json.loads(services_json)
                    if isinstance(known_services, list):
                        for service in known_services:
                            if not isinstance(service, dict):
                                continue
                            if str(service.get("proto", "")).upper() != "TCP":
                                continue
                            port = int(service.get("port", 0))
                            if 1 <= port <= 65535 and port not in known_tcp_ports:
                                known_tcp_ports.append(port)
                except (TypeError, ValueError, json.JSONDecodeError):
                    pass
                ports_to_check = list(dict.fromkeys([22, 80, 443, 445, 3389] + known_tcp_ports))[:25]
                for p in ports_to_check:
                    try:
                        with socket.create_connection((ip_str, p), timeout=0.5):
                            online = 1
                            break
                    except (OSError, socket.timeout):
                        continue
            return dev_id, online

        results = []
        if targets:
            with ThreadPoolExecutor(max_workers=24) as pool:
                results = list(pool.map(check_host, targets))

        ts = now_str()
        online_total = 0
        with get_db() as conn:
            for dev_id, is_up in results:
                if is_up:
                    online_total += 1
                    conn.execute(
                        "UPDATE devices SET is_online = 1, last_seen = ? WHERE id = ?",
                        (ts, dev_id),
                    )
                else:
                    conn.execute("UPDATE devices SET is_online = 0 WHERE id = ?", (dev_id,))

        with heartbeat_lock:
            heartbeat_state["last_run"] = ts
            heartbeat_state["remaining_sec"] = heartbeat_state["interval_sec"]
        record_app_log(
            "INFO",
            "heartbeat",
            f"Reachability heartbeat probed {len(results)} tracked IPv4 host(s): {online_total} online.",
        )
    except Exception as exc:
        record_app_log("ERROR", "heartbeat", f"Heartbeat probe failed: {exc}")
    finally:
        with heartbeat_lock:
            heartbeat_state["probing"] = False


def heartbeat_worker():
    while True:
        time.sleep(1)
        trigger_now = False
        with heartbeat_lock:
            if not heartbeat_state["enabled"] or heartbeat_state["probing"]:
                continue
            if heartbeat_state["remaining_sec"] > 1:
                heartbeat_state["remaining_sec"] -= 1
            else:
                heartbeat_state["remaining_sec"] = heartbeat_state["interval_sec"]
                trigger_now = True
        if trigger_now:
            run_heartbeat_probe_cycle()


# ------------------------------------------------------------------------------
# Web Routes & JSON API Endpoints
# ------------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ok, msg = authenticate_pam(username, password)
        if ok:
            session["user"] = username
            record_app_log("INFO", "auth", f"Authenticated Linux PAM login for '{username}'.")
            return redirect(url_for("index"))
        record_app_log("WARNING", "auth", f"Failed PAM login attempt for '{username}': {msg}")
        return render_template(
            "login.html",
            hostname=socket.gethostname(),
            error=msg,
            prefill_user=username,
        )
    if session.get("user"):
        return redirect(url_for("index"))
    return render_template(
        "login.html",
        hostname=socket.gethostname(),
        error="",
        prefill_user="",
    )


@app.route("/logout", methods=["GET", "POST"])
def logout():
    user = session.pop("user", None)
    if user:
        record_app_log("INFO", "auth", f"User '{user}' logged out.")
    return redirect(url_for("login_page"))


@app.route("/")
@login_required
def index():
    return render_template(
        "index.html",
        hostname=socket.gethostname(),
        current_user=session.get("user", "admin"),
        default_subnet=detect_default_subnet(),
    )


def serialize_device_row(r):
    try:
        svcs = json.loads(r["services_json"] or "[]")
        if not isinstance(svcs, list):
            svcs = []
    except Exception:
        svcs = []
    return {
        "id": r["id"],
        "ip_address": r["ip_address"],
        "hostname": r["hostname"] or "",
        "mac_address": r["mac_address"] or "",
        "vendor": r["vendor"] or "",
        "device_type": r["device_type"] or "VM",
        "allocation_type": r["allocation_type"] or "Static",
        "approved": int(r["approved"] or 0),
        "is_online": int(r["is_online"] or 0),
        "last_seen": r["last_seen"] or "",
        "last_probed": r["last_probed"] or "",
        "host_username": r["host_username"] or "",
        "host_password": r["host_password"] or "",
        "services": svcs,
        "notes": r["notes"] or "",
    }


@app.route("/api/devices", methods=["GET"])
@login_required
def list_devices():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM devices").fetchall()
    items = [serialize_device_row(r) for r in rows]
    items.sort(key=lambda d: int(ipaddress.IPv4Address(d["ip_address"])))
    return jsonify(items)


@app.route("/api/devices", methods=["POST"])
@login_required
def create_device():
    data = request.get_json(force=True)
    ip_raw = (data.get("ip_address") or "").strip()
    if ":" in ip_raw:
        return jsonify({"error": "IPv6 addresses are excluded. Enter a valid IPv4 address."}), 400
    try:
        ip_obj = ipaddress.ip_address(ip_raw)
        if not isinstance(ip_obj, ipaddress.IPv4Address):
            raise ValueError()
    except ValueError:
        return jsonify({"error": "Invalid IPv4 address."}), 400

    ts = now_str()
    try:
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO devices (
                    ip_address, hostname, mac_address, vendor,
                    device_type, allocation_type, approved, is_online,
                    last_seen, host_username, host_password, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, '', ?, ?, ?, ?)
                """,
                (
                    str(ip_obj),
                    (data.get("hostname") or "").strip(),
                    (data.get("mac_address") or "").strip().upper(),
                    (data.get("vendor") or "").strip(),
                    (data.get("device_type") or "VM").strip(),
                    (data.get("allocation_type") or "Static").strip(),
                    ts,
                    (data.get("host_username") or "").strip(),
                    data.get("host_password") or "",
                    (data.get("notes") or "").strip(),
                    ts,
                ),
            )
            conn.execute("DELETE FROM ignored_hosts WHERE ip_address = ?", (str(ip_obj),))
    except sqlite3.IntegrityError:
        return jsonify({"error": f"IPv4 address {ip_obj} is already assigned."}), 409

    record_app_log("INFO", "inventory", f"Added IPv4 device {ip_obj}.")
    return jsonify({"status": "created"}), 201


@app.route("/api/devices/<int:device_id>", methods=["PUT"])
@login_required
def update_device(device_id):
    data = request.get_json(force=True)
    with get_db() as conn:
        existing = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Device not found."}), 404

        if isinstance(data, dict) and set(data.keys()) == {"notes"}:
            conn.execute(
                "UPDATE devices SET notes = ? WHERE id = ?",
                ((data.get("notes") or "").strip(), device_id),
            )
            ip_val = existing["ip_address"]
        else:
            ip_raw = (data.get("ip_address") or existing["ip_address"]).strip()
            if ":" in ip_raw:
                return jsonify({"error": "IPv6 addresses are excluded."}), 400
            try:
                ip_obj = ipaddress.ip_address(ip_raw)
                if not isinstance(ip_obj, ipaddress.IPv4Address):
                    raise ValueError()
            except ValueError:
                return jsonify({"error": "Invalid IPv4 address."}), 400

            ip_val = str(ip_obj)
            notes_val = (data.get("notes") if "notes" in data else existing["notes"]) or ""
            approved_val = int(data["approved"]) if "approved" in data else int(existing["approved"] or 0)
            try:
                conn.execute(
                    """
                    UPDATE devices
                    SET ip_address = ?, hostname = ?, mac_address = ?, vendor = ?,
                        device_type = ?, allocation_type = ?, approved = ?,
                        host_username = ?, host_password = ?, notes = ?
                    WHERE id = ?
                    """,
                    (
                        ip_val,
                        (data.get("hostname") if "hostname" in data else existing["hostname"] or "").strip(),
                        (data.get("mac_address") if "mac_address" in data else existing["mac_address"] or "").strip().upper(),
                        (data.get("vendor") if "vendor" in data else existing["vendor"] or "").strip(),
                        (data.get("device_type") if "device_type" in data else existing["device_type"] or "VM").strip(),
                        (data.get("allocation_type") if "allocation_type" in data else existing["allocation_type"] or "Static").strip(),
                        approved_val,
                        (data.get("host_username") if "host_username" in data else existing["host_username"] or "").strip(),
                        data.get("host_password") if "host_password" in data else (existing["host_password"] or ""),
                        notes_val.strip(),
                        device_id,
                    ),
                )
            except sqlite3.IntegrityError:
                return jsonify({"error": f"IP address {ip_val} is already assigned to another entry."}), 409

    record_app_log("INFO", "inventory", f"Updated device {ip_val}.")
    return jsonify({"status": "updated"})


@app.route("/api/devices/approve-all", methods=["POST"])
@login_required
def approve_all_devices():
    with get_db() as conn:
        cur = conn.execute(
            """
            UPDATE devices
            SET approved = 1,
                device_type = CASE WHEN device_type = 'Unknown' THEN 'VM' ELSE device_type END,
                allocation_type = CASE WHEN allocation_type = 'Discovered' THEN 'Static' ELSE allocation_type END
            WHERE approved = 0
            """
        )
        count = cur.rowcount
    record_app_log("INFO", "inventory", f"Bulk-approved {count} pending host(s).")
    return jsonify({"status": "ok", "count": count})


@app.route("/api/devices/<int:device_id>", methods=["DELETE"])
@login_required
def delete_device(device_id):
    should_ignore = request.args.get("ignore", "0") == "1"
    with get_db() as conn:
        existing = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Device not found."}), 404
        ip_val = existing["ip_address"]
        if should_ignore:
            conn.execute(
                """
                INSERT OR IGNORE INTO ignored_hosts (ip_address, hostname, mac_address, ignored_at)
                VALUES (?, ?, ?, ?)
                """,
                (ip_val, existing["hostname"] or "", existing["mac_address"] or "", now_str()),
            )
        conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))

    record_app_log(
        "INFO",
        "inventory",
        f"Rejected {ip_val} and added to Ignored IPs." if should_ignore else f"Deleted {ip_val}.",
    )
    return jsonify({"status": "deleted"})


@app.route("/api/devices/<int:device_id>/services", methods=["POST"])
@login_required
def manage_device_services(device_id):
    data = request.get_json(force=True)
    action = data.get("action")
    with get_db() as conn:
        row = conn.execute("SELECT services_json FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return jsonify({"error": "Device not found."}), 404
        try:
            svcs = json.loads(row["services_json"] or "[]")
        except Exception:
            svcs = []

        if action == "add":
            proto = (data.get("proto") or "TCP").strip().upper()
            port = max(0, min(65535, int(data.get("port") or 0)))
            name = (data.get("name") or "CUSTOM").strip().upper()
            banner = (data.get("banner") or f"Custom {proto} entry").strip()
            svcs.append(
                {
                    "port": port,
                    "proto": proto,
                    "name": name,
                    "banner": banner,
                    "state": "open",
                    "custom": True,
                }
            )
        elif action == "delete":
            idx = int(data.get("index", -1))
            if 0 <= idx < len(svcs):
                svcs.pop(idx)

        conn.execute("UPDATE devices SET services_json = ? WHERE id = ?", (json.dumps(svcs), device_id))
    return jsonify({"status": "ok"})


@app.route("/api/devices/<int:device_id>/probe", methods=["POST"])
@login_required
def probe_device_endpoint(device_id):
    data = request.get_json(force=True)
    mode = data.get("mode", "normal")
    custom_ports = data.get("custom_ports", "")
    with get_db() as conn:
        row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return jsonify({"error": "Device not found."}), 404
        ip_str = row["ip_address"]
        existing_json = row["services_json"]

    try:
        detected = probe_single_host(ip_str, mode=mode, custom_ports=custom_ports)
        merged = merge_services_preserving_custom(existing_json, detected)
        ts = now_str()
        with get_db() as conn:
            conn.execute(
                """
                UPDATE devices
                SET services_json = ?, is_online = ?,
                    last_seen = CASE WHEN ? = 1 THEN ? ELSE last_seen END,
                    last_probed = ?
                WHERE id = ?
                """,
                (merged, int(bool(detected)), int(bool(detected)), ts, ts, device_id),
            )
        record_app_log("INFO", "scanner", f"Probed {ip_str} ({mode.upper()}): {len(detected)} protocol(s) detected; online={bool(detected)}.")
        return jsonify({"status": "ok", "count": len(detected), "online": bool(detected)})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/ignored", methods=["GET"])
@login_required
def list_ignored():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM ignored_hosts ORDER BY id DESC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/ignored/<path:ip_addr>", methods=["DELETE"])
@login_required
def remove_ignored(ip_addr):
    with get_db() as conn:
        conn.execute("DELETE FROM ignored_hosts WHERE ip_address = ?", (ip_addr.strip(),))
    record_app_log("INFO", "inventory", f"Removed {ip_addr} from Ignored IPs list.")
    return jsonify({"status": "restored"})


@app.route("/api/scan/start", methods=["POST"])
@login_required
def api_scan_start():
    data = request.get_json(force=True)
    cidr = data.get("cidr", "")
    method = data.get("method", "normal")
    try:
        norm = start_background_scan(cidr, method=method, source="Quick Scan")
        return jsonify({"status": "started", "target": norm})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 409


@app.route("/api/scan/stop", methods=["POST"])
@login_required
def api_scan_stop():
    global cancel_requested
    with scan_lock:
        cancel_requested = True
        proc = active_proc
    if proc is not None:
        try:
            proc.kill()
        except Exception:
            pass
    record_app_log("WARNING", "scanner", "Stop requested for running discovery scan.")
    return jsonify({"status": "stopping"})


@app.route("/api/scan/status", methods=["GET"])
@login_required
def api_scan_status():
    with scan_lock:
        return jsonify(dict(scan_state))


@app.route("/api/tasks", methods=["GET"])
@login_required
def api_list_tasks():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM scheduled_tasks ORDER BY id ASC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/tasks", methods=["POST"])
@login_required
def api_create_task():
    data = request.get_json(force=True)
    try:
        norm_target, _, _ = parse_scan_target(data.get("cidr", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    method = (data.get("method") or "normal").lower()
    if method not in ("light", "normal", "heavy"):
        method = "normal"
    interval_sec = max(5, int(data.get("interval_sec") or 300))
    name = (data.get("name") or "").strip() or f"Scan {norm_target}"

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO scheduled_tasks (name, cidr, method, interval_sec, remaining_sec, enabled, last_run, run_count)
            VALUES (?, ?, ?, ?, ?, 1, 'Never', 0)
            """,
            (name, norm_target, method, interval_sec, interval_sec),
        )
    record_app_log("INFO", "scheduler", f"Created scheduled task '{name}' ({norm_target}, {interval_sec}s).")
    return jsonify({"status": "created"}), 201


@app.route("/api/tasks/<int:task_id>/toggle", methods=["POST"])
@login_required
def api_toggle_task(task_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scheduled_tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            return jsonify({"error": "Task not found."}), 404
        new_en = 0 if row["enabled"] else 1
        conn.execute(
            "UPDATE scheduled_tasks SET enabled = ?, remaining_sec = ? WHERE id = ?",
            (new_en, row["interval_sec"], task_id),
        )
    return jsonify({"status": "toggled", "enabled": new_en})


@app.route("/api/tasks/<int:task_id>/restart", methods=["POST"])
@login_required
def api_restart_task(task_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM scheduled_tasks WHERE id = ?", (task_id,)).fetchone()
        if not row:
            return jsonify({"error": "Task not found."}), 404
        task = dict(row)
        conn.execute(
            "UPDATE scheduled_tasks SET enabled = 1, remaining_sec = ? WHERE id = ?",
            (task["interval_sec"], task_id),
        )
    try:
        start_background_scan(
            task["cidr"],
            task["method"],
            source=f"Task: {task['name']}",
            task_id=task_id,
        )
        return jsonify({"status": "started"})
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 409


@app.route("/api/tasks/<int:task_id>", methods=["DELETE"])
@login_required
def api_delete_task(task_id):
    with get_db() as conn:
        conn.execute("DELETE FROM scheduled_tasks WHERE id = ?", (task_id,))
    return jsonify({"status": "deleted"})


@app.route("/api/heartbeat/status", methods=["GET"])
@login_required
def api_heartbeat_status():
    with heartbeat_lock:
        return jsonify(dict(heartbeat_state))


@app.route("/api/heartbeat/config", methods=["POST"])
@login_required
def api_heartbeat_config():
    data = request.get_json(force=True)
    enabled = bool(data.get("enabled", True))
    interval_sec = max(30, int(data.get("interval_sec") or 900))
    with heartbeat_lock:
        heartbeat_state["enabled"] = enabled
        heartbeat_state["interval_sec"] = interval_sec
        heartbeat_state["remaining_sec"] = interval_sec
    record_app_log("INFO", "heartbeat", f"Heartbeat config updated (enabled={enabled}, interval={interval_sec}s).")
    return jsonify({"status": "updated"})


@app.route("/api/heartbeat/run", methods=["POST"])
@login_required
def api_heartbeat_run():
    threading.Thread(target=run_heartbeat_probe_cycle, daemon=True).start()
    return jsonify({"status": "triggered"})


@app.route("/api/logs", methods=["GET"])
@login_required
def api_list_logs():
    level = (request.args.get("level") or "ALL").upper()
    with get_db() as conn:
        if level in ("INFO", "WARNING", "ERROR"):
            rows = conn.execute(
                "SELECT * FROM system_logs WHERE level = ? ORDER BY id DESC LIMIT 250",
                (level,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM system_logs ORDER BY id DESC LIMIT 250").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/logs/clear", methods=["POST"])
@login_required
def api_clear_logs():
    with get_db() as conn:
        conn.execute("DELETE FROM system_logs")
    record_app_log("INFO", "system", "System log buffer cleared by administrator.")
    return jsonify({"status": "cleared"})


@app.route("/api/logs/download", methods=["GET"])
@login_required
def api_download_logs():
    if os.path.exists(LOG_FILE):
        return send_file(LOG_FILE, as_attachment=True, download_name="simpleipam.log")
    return jsonify({"error": "Log file not yet created."}), 404


def run_server():
    init_db()
    record_app_log("INFO", "system", f"SimpleIPAM initialized on port {PORT} (WAL mode enabled).")
    threading.Thread(target=scheduler_worker, daemon=True).start()
    threading.Thread(target=heartbeat_worker, daemon=True).start()

    try:
        from waitress import serve

        serve(
            app,
            host="0.0.0.0",
            port=PORT,
            threads=8,
            channel_timeout=30,
            connection_limit=128,
        )
    except ImportError:
        from socketserver import ThreadingMixIn
        from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

        class ThreadedWSGIServer(ThreadingMixIn, WSGIServer):
            daemon_threads = True

        class TimeoutRequestHandler(WSGIRequestHandler):
            timeout = 20

            def log_message(self, format, *args):
                pass

        httpd = make_server(
            "0.0.0.0",
            PORT,
            app,
            server_class=ThreadedWSGIServer,
            handler_class=TimeoutRequestHandler,
        )
        httpd.serve_forever()


if __name__ == "__main__":
    run_server()