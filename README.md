# SimpleIPAM

SimpleIPAM is a self-hosted IPv4 IP address management dashboard with host discovery, service/port inventory, approval workflow, scheduled scans, reachability heartbeat monitoring, SQLite persistence and Linux PAM login.

This repository keeps the application source, UI assets, deployment files and installer separate. The installer is a deployment helper; it is **not** the source of truth for the application.

## Project structure

```text
simpleipam/
├── app.py                         # Flask backend and API
├── app/
│   ├── templates/
│   │   ├── index.html             # Main dashboard markup
│   │   └── login.html             # Login page markup
│   └── static/
│       ├── css/
│       │   ├── app.css            # Dashboard theme and layout styles
│       │   ├── login.css          # Login page styles
│       │   └── tailwind.min.css   # Locally bundled Tailwind utilities
│       └── js/
│           ├── app.js             # Dashboard behaviour and API calls
│           └── login.js           # Login page theme behaviour
├── config/
│   └── simpleipam.env.example     # Runtime environment example
├── deploy/
│   └── systemd/
│       └── simpleipam.service.in  # systemd unit template
├── install.sh                    # Stable one-command entry point
├── scripts/
│   ├── install.sh                # Installer implementation
│   └── uninstall.sh              # Removes service; preserves data by default
├── tests/                         # Automated tests
├── requirements.txt
├── requirements-dev.txt
├── VERSION
└── .gitignore
```

The application backend is still kept in one Python module in this first repository conversion to avoid a risky rewrite of the scanner, scheduler and API at the same time. The UI, styles, scripts and deployment configuration are already separated. The Python backend can be split into `auth`, `database`, `scanner`, `workers` and `routes` modules as a follow-up refactor with regression tests.

## Features

- IPv4 inventory with static and discovered allocations.
- Light, Normal and Heavy Nmap discovery profiles.
- Single-host service probing and custom TCP/UDP port selection.
- Pending approval and ignored-host workflows.
- Network map, inventory tables and service details.
- Scheduled discovery tasks.
- Configurable host reachability heartbeat.
- SQLite WAL persistence and rotating application logs.
- Linux PAM authentication.
- Dark/light UI themes and local CSS/JavaScript assets.

## Requirements

- Linux host with systemd and PAM.
- Python 3.9 or newer (the system packages must include the Python venv module).
- Nmap, iproute2 and iputils/ping.
- A package manager supported by the installer: apt, dnf, pacman or zypper.
- Root access for installation, PAM policy setup, service creation and network-scanning capabilities.

The application is designed for Linux. PAM authentication, the `pwd`/`grp` modules, Linux network utilities and systemd are not intended to run on Windows or macOS.

## Install from a Git checkout

```bash
git clone <YOUR-REPOSITORY-URL> simpleipam
cd simpleipam
sudo bash install.sh
```

The root-level `install.sh` is the single, stable entry point. It delegates to `scripts/install.sh`, which deploys the modular source, creates `/opt/simpleipam`, prepares an isolated Python virtual environment, configures PAM and systemd, and prints the numbered installation progress plus the Local/LAN URLs, database, logs and service commands. Runtime data is kept separately under `/opt/simpleipam/data` and preserved on updates.

Open:

```text
http://<LINUX-HOST-IP>:5050
```

Sign in with an eligible local Linux user account. The installer does not create a web-only username or password.

### Installer options

```bash
sudo bash install.sh --help
sudo bash install.sh --port 8080
sudo bash install.sh --dir /srv/simpleipam --port 5050
sudo bash install.sh --require-sudo
sudo bash install.sh --open-firewall
```

The installer preserves the database and logs under `<install-dir>/data` when run again. It also attempts to migrate the database, secret key and logs from the previous single-installer layout (`simpleipam.db`, `.secret_key` and `logs/` directly under the old installation directory).

### Update an existing Git-based installation

```bash
cd simpleipam
git pull
sudo bash install.sh
```

The service is stopped before source files are replaced and restarted after the update. Runtime data remains under `/opt/simpleipam/data`.

### Uninstall

Remove the service and application source while retaining inventory data:

```bash
sudo bash scripts/uninstall.sh
```

To also delete the database, logs and secret key:

```bash
sudo bash scripts/uninstall.sh --purge-data
```

The service account and group are intentionally retained by the uninstall script so that files elsewhere on the host are not accidentally orphaned.

## Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
IPAM_DATA_DIR="$PWD/.local-data" python app.py
```

The local development server starts on port `5050` by default. The login flow still requires a matching PAM service policy on the Linux development host. For scanner testing, install Nmap and run on a Linux host with the necessary privileges.

Environment variables:

| Variable | Default | Description |
|---|---|---|
| `IPAM_PORT` | `5050` | HTTP listen port |
| `IPAM_PAM_SERVICE` | `simpleipam` | PAM policy filename under `/etc/pam.d/` |
| `IPAM_REQUIRE_SUDO` | `0` | Require sudo/wheel membership for web login |
| `IPAM_DATA_DIR` | `<project>/data` | Persistent database, logs and secret-key directory |

## Tests

Install development requirements and run:

```bash
python -m pytest -q
```

The tests cover address parsing, Nmap command construction, custom port validation, XML result interpretation, scan-lock re-entrancy and basic Flask route/template wiring. They do not replace live tests against real Linux PAM, Nmap, network interfaces or browsers.

## Git hygiene

Do not commit runtime data. The `.gitignore` excludes the SQLite database, logs, generated secret key, virtual environments and local test artifacts. Keep `data/` outside version control because it contains the live inventory and other instance-specific state.

Before making this repository public, choose and add a `LICENSE` that matches how you want others to use and redistribute the project. No license has been selected in this repository conversion.

## Publish to GitHub

See [`docs/github-upload.md`](docs/github-upload.md) for the initial push, update and tagged-release commands.

## Release workflow

1. Update `VERSION` and the release notes.
2. Run the test suite and syntax checks.
3. Test install, upgrade and uninstall on a disposable Debian/Ubuntu VM.
4. Commit and push the changes.
5. Create a Git tag such as `v0.2.0` and publish a GitHub Release.

For a public distribution, users should install from a tagged release rather than a moving development branch.
