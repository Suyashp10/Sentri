# Sentri

> A web-based static analysis platform that scans codebases for vulnerabilities using **Bandit**, **Semgrep**, a built-in secrets detector, and **OSV-powered SCA (Software Composition Analysis)**. Built with Flask.



## Features

| Category | Details |
|---|---|
| **Multi-scanner pipeline** | Bandit (Python), Semgrep (Python/JS/TS/Java/Go/PHP/Ruby/C/C++), regex + entropy-based secrets detection, OSV.dev SCA |
| **OWASP Top 10 mapping** | Every finding tagged with the relevant OWASP 2021 category |
| **Severity classification** | HIGH / MEDIUM / LOW / INFO — normalised across all scanners |
| **Risk score** | Weighted aggregate score (0–100) based on finding severity |
| **File-tree sidebar** | Per-file breakdown with per-severity counts |
| **Scan history** | Browse, reload, and delete all previous scans |
| **False-positive suppression** | Toggle any finding as suppressed; summaries update live |
| **Export reports** | Download full JSON report or a styled standalone HTML report |
| **GitHub / GitLab scanning** | Paste any public HTTPS repo URL — Sentri clones and scans it |
| **Tool status monitor** | Live indicator of which scanners (bandit, semgrep, git) are available |
| **Theme toggle** | Light / dark mode |
| **ZIP upload** | Scan entire codebases, not just single files |



## Setup

### Prerequisites

- Python 3.10+
- pip
- `git` (required for GitHub/GitLab URL scanning)

### Install

```bash
git clone https://github.com/Suyashp10/sentri
cd sentri
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

pip install -r requirements.txt
```

### Run

```bash
python app.py
```

Open [http://localhost:5000](http://localhost:5000)



## Usage

### Upload scan
1. Click **Upload** and select a `.zip` archive or a single source file
2. Click **Run Scan**
3. Review findings grouped by severity — each pinned to its OWASP category
4. Click any finding to expand the vulnerable code snippet
5. Toggle findings as **Suppressed** to mark false positives
6. **Export JSON** or **Export HTML** to share or store the report

### URL scan (GitHub / GitLab)
1. Paste a public `https://github.com/…` or `https://gitlab.com/…` URL
2. Click **Scan Repository** — Sentri performs a shallow clone and runs the full pipeline

### Scan history
- Click **History** in the sidebar to browse all previous scans
- Click any scan to reload its results
- Delete individual scans from the history view



## Supported Languages

| Language | Scanners |
|---|---|
| Python | Bandit · Secrets · SCA |
| JavaScript / TypeScript | Semgrep · Secrets · SCA |
| Java | Semgrep · Secrets |
| Go | Semgrep · Secrets |
| PHP | Semgrep · Secrets |
| Ruby | Semgrep · Secrets |
| C / C++ | Semgrep · Secrets |
| C# | Secrets |



## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serves the frontend |
| `POST` | `/scan` | Upload a file or ZIP and run a full scan |
| `POST` | `/scan/url` | Scan a public GitHub / GitLab repository URL |
| `GET` | `/history` | List all saved scan reports |
| `GET` | `/report/<scan_id>` | Fetch a single scan report (JSON) |
| `GET` | `/report/<scan_id>/download` | Download report as JSON attachment |
| `GET` | `/report/<scan_id>/html` | Download report as styled HTML |
| `POST` | `/report/<scan_id>/suppress` | Toggle suppression on a finding by index |
| `DELETE` | `/report/<scan_id>` | Delete a saved scan report |
| `GET` | `/tools/status` | Check availability of bandit, semgrep, git |



## Tech Stack

- **Backend**: Python 3.10+, Flask 3, Werkzeug 3
- **Scanners**: Bandit, Semgrep, built-in regex/entropy secrets engine, OSV.dev batch API
- **Frontend**: HTML / CSS / Vanilla JS (zero frameworks)
- **Deployment**: Any WSGI-compatible Python host (Render, Railway, Fly.io, etc.)



## Security Notes

- Repository URLs are validated against an allowlist (`github.com`, `gitlab.com`) and sanitised to prevent shell injection before being passed to `git clone`
- All user-supplied strings are HTML-escaped before appearing in generated reports
- Dependency queries are capped at 100 packages per scan (OSV batch API limit); a warning is logged when the cap is hit
- Uploaded files are processed in isolated temporary directories that are always cleaned up, even on error



## Roadmap

- [ ] GitHub Actions CI integration example
- [ ] PDF report export
- [ ] SARIF output format
- [ ] Private repo scanning via personal access token
- [ ] Trend charts across scan history

