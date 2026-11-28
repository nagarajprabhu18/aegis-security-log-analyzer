# AEGIS — Security Log Analyzer

A local-first Linux security log analysis dashboard built with Python, Flask, SQLite,
HTML, CSS and JavaScript. It parses common Linux SSH authentication and sudo messages,
stores recognized events, and provides basic rule-based detection.

## Safety and limitations

- Analyze logs from systems you own or are authorized to administer.
- This application binds to `127.0.0.1` only by default.
- Do not expose Flask's development server to a network or the public internet.
- Uploaded logs may contain usernames, IP addresses and other sensitive operational
  details. Use sample or sanitized logs when learning.
- Brute-force detection is a simple threshold over all imported events, not a
  time-windowed SIEM correlation rule. Validate every signal against source logs.
- Supported patterns focus on common Linux `auth.log` / `secure` SSH and sudo lines.
  Unknown formats are ignored, not treated as benign.
- Upload size is limited to 2 MB and each file is capped at 20,000 lines.

## Features

- Upload `.log` and `.txt` files through a web interface
- Parse SSH failed logins, successful logins, and sudo activity
- Validate and extract IPv4 addresses
- Store recognized events in SQLite with duplicate suppression
- Dashboard KPIs, recent events, source IP counts and brute-force threshold signals
- Filter events by type
- Export stored events as CSV
- Load an included sample dataset and clear the local event database

## Kali Linux installation

### 1. Install system packages

```bash
sudo apt update
sudo apt install -y python3 python3-venv
```

### 2. Extract the project ZIP

If downloaded to `~/Downloads`:

```bash
cd ~/Downloads
unzip security-log-analyzer.zip
cd security-log-analyzer
```

### 3. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Start the dashboard

```bash
python3 app.py
```

Open Firefox and visit:

```text
http://127.0.0.1:5050
```

Stop the server with `Ctrl+C`. Leave the virtual environment with `deactivate`.

## First run: sample dataset

Click **Load sample dataset** in the dashboard. The included sample file uses TEST-NET
documentation IP addresses (203.0.113.0/24, 198.51.100.0/24 and 192.0.2.0/24), which
are reserved for examples and do not identify real public hosts.

The sample contains five failed SSH logins from one source IP, one successful SSH
login, and one sudo activity. The dashboard should show a brute-force threshold signal.

## Analyze a real local Linux auth log

On Kali/Debian, the usual file is `/var/log/auth.log`. On some distributions it may
be `/var/log/secure` or logs may be available only through systemd journal.

Check whether the file exists:

```bash
ls -l /var/log/auth.log
```

If permitted, copy it to your home directory before uploading:

```bash
cp /var/log/auth.log ~/auth-log-copy.log
```

If permission is denied, use an authorized administrative workflow to read/copy it.
Avoid changing system permissions just to make this demo work. Upload `auth-log-copy.log`
through the dashboard. Treat real logs as sensitive data and do not share them publicly.

## API endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/api/summary` | KPI and aggregate data |
| GET | `/api/events?limit=100&type=ALL` | Event records |
| POST | `/api/ingest` | Multipart log upload (`file`) |
| POST | `/api/sample` | Load bundled sample dataset |
| GET | `/api/export` | Download all events as CSV |
| POST | `/api/clear` | Delete all stored events |

## Project structure

```text
security-log-analyzer/
├── app.py
├── requirements.txt
├── README.md
├── data/                    # SQLite DB is created on first run
├── sample_logs/
│   └── auth_sample.log
├── static/
│   ├── app.js
│   └── style.css
└── templates/
    └── index.html
```

## Event model

Each stored record includes: timestamp, source filename, hostname, process, event
type, severity, username, source IP, normalized details, original raw line and
ingestion timestamp. SQLite enforces a uniqueness key on `(source, raw_line)` so
re-importing the same file does not create duplicate records.

## Detection logic

- `SSH_FAILED_LOGIN` — failed password, invalid user, or PAM authentication failure.
- `SSH_SUCCESS_LOGIN` — accepted SSH password/public-key login or a generic session-open
  message.
- `SUDO_ACTIVITY` — sudo command activity.
- `OTHER` — unrecognized records are skipped from the event database.

A source IP with five or more imported failed SSH events is listed as a brute-force
signal. For production use, implement time windows, allowlists, event normalization,
authentication, authorization, audit logging, retention controls and stronger parsers.

## Troubleshooting

**`externally-managed-environment`**

Use the virtual environment steps above. Do not use `sudo pip`.

**`ModuleNotFoundError: No module named 'flask'`**

Activate `.venv` and run:

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

**Port 5050 is already in use**

Stop the other local service or change `port=5050` in the final `app.run(...)` line
of `app.py`, then open the matching URL.

**No events found**

Try the sample dataset first. The parser supports selected SSH and sudo patterns;
other log formats may not match. Inspect a sanitized source line and extend the
parser deliberately.

**Permission denied reading `/var/log/auth.log`**

Use an authorized copy of the file. Do not make the log world-readable.

## Suggested advanced extensions

1. Add time-windowed brute-force correlation (for example, 5 failures in 5 minutes).
2. Add severity scoring and configurable detection rules.
3. Add a React frontend or REST API authentication.
4. Add MySQL/PostgreSQL for multi-user deployment.
5. Add JSON journald ingestion and Nginx/Apache parsers.
6. Add unit tests, structured logging, CSRF protection and role-based access control.

This is an educational local lab project, not a production SIEM.
