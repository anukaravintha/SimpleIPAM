# Architecture overview

## Runtime layout

The Git repository contains source code and deployment definitions only. A deployed instance has a separate persistent data directory:

```text
/opt/simpleipam/
├── app.py
├── app/
│   ├── templates/
│   └── static/
├── venv/
└── data/
    ├── simpleipam.db
    ├── .secret_key
    └── logs/
```

The installer copies source/assets into the installation directory and creates the virtual environment. `IPAM_DATA_DIR` points to the data directory so a Git update does not replace the database, logs or session secret.

## Request flow

- Flask serves `app/templates` and `app/static`.
- Browser JavaScript calls authenticated `/api/...` endpoints.
- Flask routes read and update the SQLite database through `get_db()`.
- The scan worker starts Nmap subprocesses and persists discovered devices.
- The scheduler starts due scans; the heartbeat worker periodically checks known devices.
- Linux PAM authenticates local host accounts using the PAM service name configured through `IPAM_PAM_SERVICE`.

## Future backend modules

The Python backend remains in `app.py` during this initial repository conversion so the current API and scan behaviours are preserved. A future refactor should separate these responsibilities behind tests:

- `auth.py`: PAM authentication and login decorator.
- `database.py`: schema, migrations, and database connection lifecycle.
- `scanner.py`: target parsing, Nmap command generation, XML parsing and scan worker.
- `workers.py`: scheduled scans and reachability heartbeat.
- `routes/`: web pages and API endpoints.
- `config.py`: runtime settings and persistent data paths.

Move one concern at a time and keep the existing endpoint and SQLite schema compatibility unless a migration is explicitly introduced.
