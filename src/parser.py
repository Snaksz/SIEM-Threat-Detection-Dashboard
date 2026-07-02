"""
Log parser for Linux-style authentication logs (/var/log/auth.log, sshd + sudo).

Classic syslog lines have no year ("Jul  1 03:14:22 host sshd[123]: ..."), so the
caller supplies the year to anchor timestamps against (default: current year).
This is a known real-world SIEM gotcha, not an oversight — see README.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

import pandas as pd

SYSLOG_LINE_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w.\-/]+)(\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

IP_RE = r"(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

PATTERNS = [
    ("ssh_failed", "failure", re.compile(
        rf"^Failed password for (invalid user )?(?P<user>\S+) from {IP_RE} port (?P<port>\d+)"
    )),
    ("ssh_success", "success", re.compile(
        rf"^Accepted (password|publickey) for (?P<user>\S+) from {IP_RE} port (?P<port>\d+)"
    )),
    ("ssh_invalid_user", "failure", re.compile(
        rf"^Invalid user (?P<user>\S+) from {IP_RE}"
    )),
    ("ssh_disconnect", "info", re.compile(
        rf"^Connection closed by (authenticating user )?(?P<user>\S+)?\s*{IP_RE}"
    )),
    ("sudo_auth_failure", "failure", re.compile(
        r"^pam_unix\(sudo:auth\): authentication failure.*?\buser=(?P<user>\S+)"
    )),
    ("sudo_denied", "failure", re.compile(
        r"^\s*(?P<user>\S+)\s*:\s*command not allowed\s*;.*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.*)$"
    )),
    ("sudo_command", "success", re.compile(
        r"^\s*(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.*)$"
    )),
]

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1
)}


def _classify(message: str) -> tuple[str, str, dict]:
    for event_type, status, pattern in PATTERNS:
        m = pattern.match(message)
        if m:
            return event_type, status, m.groupdict()
    return "other", "info", {}


def parse_line(line: str, year: int) -> Optional[dict]:
    line = line.rstrip("\n")
    if not line.strip():
        return None

    m = SYSLOG_LINE_RE.match(line)
    if not m:
        return None

    g = m.groupdict()
    month = MONTHS.get(g["month"])
    if month is None:
        return None

    try:
        ts = datetime.strptime(
            f"{year}-{month:02d}-{int(g['day']):02d} {g['time']}", "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None

    event_type, status, fields = _classify(g["message"])

    return {
        "ts": ts.isoformat(),
        "host": g["host"],
        "process": g["process"],
        "pid": int(g["pid"]) if g.get("pid") else None,
        "event_type": event_type,
        "status": status,
        "username": fields.get("user") or fields.get("target_user"),
        "src_ip": fields.get("ip"),
        "port": int(fields["port"]) if fields.get("port") else None,
        "command": fields.get("command"),
        "message": g["message"],
        "raw_line": line,
    }


def parse_file(path: str, year: Optional[int] = None) -> pd.DataFrame:
    """Parse a syslog-style auth log file into a DataFrame of events."""
    if year is None:
        year = datetime.now().year

    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            row = parse_line(line, year)
            if row:
                rows.append(row)

    columns = [
        "ts", "host", "process", "pid", "event_type", "status",
        "username", "src_ip", "port", "command", "message", "raw_line",
    ]
    df = pd.DataFrame(rows, columns=columns)
    if not df.empty:
        df["ts"] = pd.to_datetime(df["ts"])
    return df


def parse_text(text: str, year: Optional[int] = None) -> pd.DataFrame:
    """Parse in-memory log text (e.g. an uploaded file) into a DataFrame of events."""
    if year is None:
        year = datetime.now().year

    rows = [row for line in text.splitlines() if (row := parse_line(line, year))]

    columns = [
        "ts", "host", "process", "pid", "event_type", "status",
        "username", "src_ip", "port", "command", "message", "raw_line",
    ]
    df = pd.DataFrame(rows, columns=columns)
    if not df.empty:
        df["ts"] = pd.to_datetime(df["ts"])
    return df
