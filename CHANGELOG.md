# Changelog

## 0.1.0 — Initial modular repository

- Split the generated installer payload into independently versioned Python, HTML, CSS and JavaScript files.
- Added a thin repository-based installer and a conservative uninstall script.
- Added a systemd service template, runtime environment example and project documentation.
- Moved instance data to `IPAM_DATA_DIR` so source updates preserve the SQLite database, logs and session secret.
- Added migration support for the previous single-installer data layout.
- Made the scan-state lock re-entrant to avoid cancellation deadlocks when scan logging occurs while scan state is locked.
- Added automated tests and GitHub Actions syntax/test workflow.
- Corrected custom-probe reachability handling when Nmap reports a host up but finds no open services.
- Kept cancellation during inventory synchronization classified as a cancelled scan rather than a scan failure.
- Made the network map display assigned `.0` and `.255` addresses while retaining their reserved-address treatment for unassigned cells.
- Added a GitHub publishing guide.

This release keeps the existing Python backend in one module to minimize behaviour changes during the repository conversion. See `docs/architecture.md` for the planned incremental backend split.
