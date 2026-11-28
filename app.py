#!/usr/bin/env python3
"""Security Log Analyzer: local Flask dashboard + SQLite event store."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from flask import Flask, Response, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "security_events.db"
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
MAX_LINES = 20000

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

# Common Linux auth.log / secure patterns. Unknown lines are ignored rather than guessed.
SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<process>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
ISO_RE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)\s+(?P<message>.*)$")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")

FAILED_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.I),
    re.compile(r"authentication failure;.*?rhost=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?user=(?P<user>\S+)", re.I),
    re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.I),
]
SUCCESS_PATTERNS = [
    re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.I),
    re.compile(r"session opened for user (?P<user>\S+)", re.I),
]
SUDO_RE = re.compile(r"\bsudo:.*?\b(?P<user>[\w.-]+)\s*:", re.I)
SUDO_CMD_RE = re.compile(r"\bCOMMAND=(?P<command>.+)$", re.I)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                source TEXT NOT NULL,
                hostname TEXT,
                process TEXT,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                details TEXT NOT NULL,
                raw_line TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(source, raw_line)
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON events(event_time)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip)")
        conn.commit()


def valid_ip(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_timestamp(line: str):
    """Parse ISO timestamps or syslog timestamps; syslog year uses current year."""
    iso = ISO_RE.match(line)
    if iso:
        raw = iso.group("ts").replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat(timespec="seconds"), iso.group("message"), None, None
        except ValueError:
            pass

    syslog = SYSLOG_RE.match(line)
    if syslog:
        now = datetime.now()
        try:
            dt = datetime.strptime(
                f"{now.year} {syslog.group('month')} {syslog.group('day')} {syslog.group('clock')}",
                "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)
            return dt.isoformat(timespec="seconds"), syslog.group("message"), syslog.group("host"), syslog.group("process")
        except ValueError:
            return None, syslog.group("message"), syslog.group("host"), syslog.group("process")

    # Accept un-timestamped ssh messages for lab/test logs, but label ingestion time.
    return utc_now(), line.strip(), None, None


def classify_line(raw_line: str):
    event_time, message, hostname, process = parse_timestamp(raw_line)
    lower = message.lower()
    event_type, severity, username, source_ip, details = "OTHER", "INFO", None, None, message[:500]

    for pattern in FAILED_PATTERNS:
        match = pattern.search(message)
        if match:
            event_type, severity = "SSH_FAILED_LOGIN", "HIGH"
            username = match.groupdict().get("user")
            source_ip = valid_ip(match.groupdict().get("ip"))
            details = f"Failed SSH authentication for user {username or 'unknown'}"
            break
    else:
        for pattern in SUCCESS_PATTERNS:
            match = pattern.search(message)
            if match:
                event_type, severity = "SSH_SUCCESS_LOGIN", "INFO"
                username = match.groupdict().get("user")
                source_ip = valid_ip(match.groupdict().get("ip"))
                details = f"Successful authentication for user {username or 'unknown'}"
                break
        else:
            sudo = SUDO_RE.search(message)
            command = SUDO_CMD_RE.search(message)
            if sudo or command or "sudo:" in lower:
                event_type, severity = "SUDO_ACTIVITY", "MEDIUM"
                username = sudo.group("user") if sudo else None
                details = f"Privilege activity: {command.group('command')[:300]}" if command else "Sudo activity detected"

    # For otherwise recognized events, retain an IP if a valid IPv4 address exists.
    if not source_ip:
        for candidate in IP_RE.findall(message):
            source_ip = valid_ip(candidate)
            if source_ip:
                break

    return {
        "event_time": event_time,
        "hostname": hostname,
        "process": process,
        "event_type": event_type,
        "severity": severity,
        "username": (username or "")[:128] or None,
        "source_ip": source_ip,
        "details": details[:500],
        "raw_line": raw_line[:4000],
    }


def analyze_lines(lines, source_name):
    parsed = []
    ignored = 0
    for raw in lines[:MAX_LINES]:
        raw = raw.rstrip("\r\n")
        if not raw.strip():
            continue
        event = classify_line(raw)
        if event["event_type"] == "OTHER":
            ignored += 1
            continue
        event["source"] = source_name[:255]
        event["created_at"] = utc_now()
        parsed.append(event)
    return parsed, ignored


def save_events(events):
    if not events:
        return 0
    with sqlite3.connect(DB_PATH) as conn:
        before = conn.total_changes
        conn.executemany("""
            INSERT OR IGNORE INTO events
            (event_time, source, hostname, process, event_type, severity,
             username, source_ip, details, raw_line, created_at)
            VALUES (:event_time, :source, :hostname, :process, :event_type,
                    :severity, :username, :source_ip, :details, :raw_line, :created_at)
        """, events)
        conn.commit()
        return conn.total_changes - before


def detect_bruteforce(threshold=5):
    """Aggregate failed logins by source IP over all imported events."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT source_ip, COUNT(*) AS attempts,
                   MIN(event_time) AS first_seen, MAX(event_time) AS last_seen
            FROM events
            WHERE event_type='SSH_FAILED_LOGIN' AND source_ip IS NOT NULL
            GROUP BY source_ip HAVING COUNT(*) >= ?
            ORDER BY attempts DESC
        """, (threshold,)).fetchall()
    return [dict(row) for row in rows]


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/summary")
def summary():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        total = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        open_alerts = conn.execute("SELECT COUNT(*) AS n FROM events WHERE severity='HIGH'").fetchone()["n"]
        failed = conn.execute("SELECT COUNT(*) AS n FROM events WHERE event_type='SSH_FAILED_LOGIN'").fetchone()["n"]
        success = conn.execute("SELECT COUNT(*) AS n FROM events WHERE event_type='SSH_SUCCESS_LOGIN'").fetchone()["n"]
        types = [dict(r) for r in conn.execute(
            "SELECT event_type, COUNT(*) AS count FROM events GROUP BY event_type ORDER BY count DESC"
        )]
        recent = [dict(r) for r in conn.execute(
            "SELECT id,event_time,event_type,severity,username,source_ip,details,source "
            "FROM events ORDER BY id DESC LIMIT 12"
        )]
        top_ips = [dict(r) for r in conn.execute(
            "SELECT source_ip,COUNT(*) AS attempts FROM events "
            "WHERE event_type='SSH_FAILED_LOGIN' AND source_ip IS NOT NULL "
            "GROUP BY source_ip ORDER BY attempts DESC LIMIT 8"
        )]
    return jsonify({
        "total_events": total, "high_severity": open_alerts,
        "failed_logins": failed, "successful_logins": success,
        "event_types": types, "recent_events": recent,
        "top_failed_ips": top_ips, "bruteforce_alerts": detect_bruteforce()
    })


@app.get("/api/events")
def events():
    limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
    event_type = request.args.get("type")
    query = ("SELECT id,event_time,source,hostname,process,event_type,severity,username,"
             "source_ip,details FROM events")
    params = []
    if event_type and event_type != "ALL":
        query += " WHERE event_type=?"
        params.append(event_type)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute(query, params)]
    return jsonify({"events": rows})


@app.post("/api/ingest")
def ingest():
    if "file" not in request.files:
        return jsonify({"error": "Choose a log file to upload."}), 400
    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "No file selected."}), 400
    if Path(file.filename).suffix.lower() not in {".log", ".txt"}:
        return jsonify({"error": "Upload a .log or .txt file."}), 400
    content = file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        return jsonify({"error": "File exceeds the 2 MB upload limit."}), 413
    try:
        decoded = content.decode("utf-8", errors="replace")
    except Exception:
        return jsonify({"error": "Could not read this text log file."}), 400
    lines = decoded.splitlines()
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES]
    source_name = Path(file.filename).name
    parsed, ignored = analyze_lines(lines, source_name)
    inserted = save_events(parsed)
    return jsonify({
        "message": "Log file analyzed.",
        "lines_read": len(lines),
        "recognized_events": len(parsed),
        "new_events_saved": inserted,
        "ignored_lines": ignored,
        "duplicate_events": len(parsed) - inserted,
        "bruteforce_alerts": detect_bruteforce()
    })


@app.get("/api/export")
def export_csv():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id,event_time,source,hostname,process,event_type,severity,username,"
            "source_ip,details FROM events ORDER BY id DESC"
        ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id","event_time","source","hostname","process","event_type",
                     "severity","username","source_ip","details"])
    for row in rows:
        writer.writerow([row[k] for k in row.keys()])
    return Response(
        output.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=security-events.csv"}
    )


@app.post("/api/clear")
def clear_events():
    # Explicit local dashboard action; no authentication because app binds to localhost.
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM events")
        conn.commit()
    return jsonify({"message": "All imported events cleared."})



@app.post("/api/sample")
def load_sample():
    sample_path = BASE_DIR / "sample_logs" / "auth_sample.log"
    lines = sample_path.read_text(encoding="utf-8").splitlines()
    parsed, ignored = analyze_lines(lines, "auth_sample.log")
    inserted = save_events(parsed)
    return jsonify({"new_events_saved": inserted, "recognized_events": len(parsed), "ignored_lines": ignored})


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "Upload exceeds the 2 MB limit."}), 413


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5050, debug=False)
else:
    init_db()
