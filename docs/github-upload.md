# Publish SimpleIPAM to GitHub

## 1. Create the GitHub repository

On GitHub, create a new empty repository named `simpleipam`. Do not initialize it with a README, `.gitignore` or license because this project already contains those files and its own documentation.

## 2. Push this project

Run these commands from the root of the extracted project directory. Replace the repository URL with your own GitHub URL:

```bash
git init -b main
git status --short
git add .
git commit -m "Initial modular SimpleIPAM project"
git remote add origin https://github.com/YOUR-USERNAME/simpleipam.git
git push -u origin main
```

Review `git status --short` before `git add`. The `.gitignore` excludes database files, runtime logs, generated session secrets, virtual environments and local test data.

## 3. Install from your repository

On a Linux server:

```bash
git clone https://github.com/YOUR-USERNAME/simpleipam.git
cd simpleipam
sudo bash install.sh
```

## 4. Publish an update

After editing and testing the source:

```bash
git add .
git commit -m "Describe the change"
git push
```

For a release, update `VERSION` and `CHANGELOG.md`, then tag the commit:

```bash
git tag -a v0.1.0 -m "SimpleIPAM 0.1.0"
git push origin v0.1.0
```

Use a new version number for each subsequent release.

## 5. Licensing

Choose a license before inviting public reuse or contributions. No license has been selected for this repository; do not assume that a public GitHub repository automatically grants permission to redistribute or modify its code.
