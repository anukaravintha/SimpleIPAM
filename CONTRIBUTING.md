# Contributing

1. Create a feature branch; do not work directly on the release branch.
2. Keep backend logic, templates, CSS, JavaScript, deployment files and tests in their respective locations.
3. Do not commit local databases, logs, generated secret keys, hostnames, credentials or scan results.
4. Add or update tests for behaviour changes.
5. Run `bash -n scripts/install.sh scripts/uninstall.sh`, `python -m py_compile app.py`, `node --check app/static/js/app.js` and `node --check app/static/js/login.js` before opening a pull request.
6. Include the Linux distribution, Python version and Nmap version when reporting installation or scan problems.

Large backend refactors should be made incrementally. Preserve the API response shapes and database schema unless a migration is included and tested.
