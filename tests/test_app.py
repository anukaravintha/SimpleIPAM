import importlib.util
import os
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEST_DATA = PROJECT_ROOT / ".test-data"
os.environ["IPAM_DATA_DIR"] = str(TEST_DATA)

spec = importlib.util.spec_from_file_location("simpleipam_app", PROJECT_ROOT / "app.py")
app_module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(app_module)


@pytest.fixture
def client():
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


def test_parse_single_ipv4():
    assert app_module.parse_scan_target("192.0.2.10") == ("192.0.2.10", "192.0.2.10", 1)


def test_parse_ipv4_range():
    normalized, nmap_spec, count = app_module.parse_scan_target("192.0.2.10-20")
    assert normalized == "192.0.2.10-192.0.2.20"
    assert nmap_spec == "192.0.2.10-20"
    assert count == 11


def test_parse_ipv4_cidr():
    normalized, nmap_spec, count = app_module.parse_scan_target("192.0.2.99/29")
    assert normalized == "192.0.2.96/29"
    assert nmap_spec == "192.0.2.96/29"
    assert count == 6


def test_rejects_large_subnet():
    with pytest.raises(ValueError, match="/20"):
        app_module.parse_scan_target("10.0.0.0/16")


def test_rejects_ipv6():
    with pytest.raises(ValueError, match="IPv6"):
        app_module.parse_scan_target("2001:db8::1")


def test_custom_port_normalization():
    spec, has_tcp, has_udp = app_module.normalize_custom_ports("T:80,443,U:53,500-501")
    assert spec == "T:80,443,U:53,500-501"
    assert has_tcp is True
    assert has_udp is True


@pytest.mark.parametrize("value", ["0", "65536", "80-70", "abc", "80,,443", "T:0"])
def test_rejects_invalid_custom_ports(value):
    with pytest.raises(ValueError):
        app_module.normalize_custom_ports(value)


def test_normal_scan_has_routed_host_discovery_probes():
    cmd = app_module.build_nmap_cmd("192.0.2.0/24", "normal")
    assert "-PS22,80,443,445,3389" in cmd
    assert "-PA80,443" in cmd


def test_heavy_scan_description_matches_udp_scope():
    cmd = app_module.build_nmap_cmd("192.0.2.10", "heavy")
    ports = cmd[cmd.index("-p") + 1]
    assert "T:1-65535" in ports
    assert "U:53,67,68,69" in ports
    assert "U:1-65535" not in ports


def test_nmap_xml_does_not_invent_icmp_for_tcp_discovery(monkeypatch):
    monkeypatch.setattr(app_module, "resolve_hostname_fast", lambda _ip: "")
    xml = '''<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up" reason="syn-ack" />
        <address addr="192.0.2.10" addrtype="ipv4" />
        <ports>
          <port protocol="tcp" portid="8080">
            <state state="open" />
            <service name="http-proxy" />
          </port>
        </ports>
      </host>
    </nmaprun>'''
    result = app_module.parse_nmap_discovery_xml(xml)
    assert len(result) == 1
    protocols = [service["proto"] for service in result[0]["services"]]
    assert "ICMP" not in protocols
    assert "TCP" in protocols


def test_scan_log_lock_is_reentrant():
    # append_scan_log takes scan_lock itself. This must remain safe when a caller
    # already holds the same lock (e.g. scan cancellation state updates).
    with app_module.scan_lock:
        app_module.append_scan_log("test entry")
    assert any("test entry" in line for line in app_module.scan_state["logs"])


def test_login_page_and_protected_dashboard(client):
    login = client.get("/login")
    assert login.status_code == 200
    assert b"SimpleIPAM" in login.data

    protected = client.get("/")
    assert protected.status_code in (302, 303)

    with client.session_transaction() as session:
        session["user"] = "test-user"
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert b"data-default-subnet" in dashboard.data


def test_ui_assets_are_local_and_external_font_cdn_is_not_required():
    login = (PROJECT_ROOT / "app/templates/login.html").read_text()
    index = (PROJECT_ROOT / "app/templates/index.html").read_text()
    assert "fonts.googleapis.com" not in login + index
    assert "css/tailwind.min.css" in login + index
    assert "js/app.js" in index
    assert "js/login.js" in login


def test_probe_confirms_reachability_when_nmap_finds_no_open_services(monkeypatch):
    xml = '''<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up" reason="user-set" />
        <address addr="192.0.2.10" addrtype="ipv4" />
        <ports></ports>
      </host>
    </nmaprun>'''
    monkeypatch.setattr(app_module.shutil, "which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(app_module, "run_managed_nmap", lambda *a, **k: (0, xml, ""))
    monkeypatch.setattr(
        app_module,
        "ping_sweep_fallback",
        lambda _ip: [{"services": [{"proto": "ICMP", "port": 0, "name": "PING"}]}],
    )
    services = app_module.probe_single_host("192.0.2.10", mode="normal")
    assert services
    assert services[0]["proto"] == "ICMP"
