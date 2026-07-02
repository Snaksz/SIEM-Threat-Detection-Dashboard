import sys
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import detectors  # noqa: E402

COLUMNS = ["ts", "host", "process", "pid", "event_type", "status",
           "username", "src_ip", "port", "command", "message", "raw_line"]


def make_df(rows: list[dict]) -> pd.DataFrame:
    defaults = {c: None for c in COLUMNS}
    full_rows = [{**defaults, **r} for r in rows]
    df = pd.DataFrame(full_rows, columns=COLUMNS)
    df["ts"] = pd.to_datetime(df["ts"])
    return df


BASE = datetime(2024, 7, 1, 3, 0, 0)


def test_detect_brute_force_ips_flags_burst():
    rows = [
        {"ts": BASE + timedelta(minutes=i), "host": "web01", "event_type": "ssh_failed",
         "status": "failure", "username": "root", "src_ip": "203.0.113.7"}
        for i in range(6)
    ]
    df = make_df(rows)
    alerts = detectors.detect_brute_force_ips(df, threshold=5, window_minutes=5)
    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "203.0.113.7"
    assert alerts[0]["event_count"] == 5
    assert alerts[0]["severity"] == "Medium"


def test_detect_brute_force_ips_ignores_quiet_ip():
    rows = [
        {"ts": BASE, "host": "web01", "event_type": "ssh_failed",
         "status": "failure", "username": "root", "src_ip": "203.0.113.7"},
        {"ts": BASE + timedelta(minutes=1), "host": "web01", "event_type": "ssh_failed",
         "status": "failure", "username": "root", "src_ip": "203.0.113.7"},
    ]
    df = make_df(rows)
    alerts = detectors.detect_brute_force_ips(df, threshold=5, window_minutes=5)
    assert alerts == []


def test_detect_success_after_failures():
    ip = "203.0.113.7"
    rows = [
        {"ts": BASE + timedelta(seconds=i * 10), "host": "web01", "event_type": "ssh_failed",
         "status": "failure", "username": "admin", "src_ip": ip}
        for i in range(4)
    ]
    rows.append({
        "ts": BASE + timedelta(seconds=50), "host": "web01", "event_type": "ssh_success",
        "status": "success", "username": "admin", "src_ip": ip,
    })
    df = make_df(rows)
    alerts = detectors.detect_success_after_failures(df, fail_threshold=3, window_minutes=15)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["event_count"] == 5
    assert alerts[0]["username"] == "admin"


def test_detect_off_hours_login_flagged():
    rows = [{"ts": BASE.replace(hour=2), "host": "web01", "event_type": "ssh_success",
             "status": "success", "username": "carol", "src_ip": "10.0.0.31"}]
    df = make_df(rows)
    alerts = detectors.detect_off_hours_logins(df, business_start=9, business_end=18)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["username"] == "carol"


def test_detect_off_hours_login_not_flagged_during_business_hours():
    rows = [{"ts": BASE.replace(hour=10), "host": "web01", "event_type": "ssh_success",
             "status": "success", "username": "carol", "src_ip": "10.0.0.31"}]
    df = make_df(rows)
    alerts = detectors.detect_off_hours_logins(df, business_start=9, business_end=18)
    assert alerts == []


def test_detect_sudo_abuse():
    rows = [
        {"ts": BASE + timedelta(minutes=i), "host": "web01", "event_type": "sudo_denied",
         "status": "failure", "username": "admin"}
        for i in range(4)
    ]
    df = make_df(rows)
    alerts = detectors.detect_sudo_abuse(df, threshold=3, window_minutes=10)
    assert len(alerts) == 1
    assert alerts[0]["username"] == "admin"
    assert alerts[0]["severity"] == "Medium"


def test_detect_failed_login_spikes_per_host():
    rows = [
        {"ts": BASE + timedelta(minutes=i), "host": "web01", "event_type": "ssh_failed",
         "status": "failure", "username": f"user{i}", "src_ip": f"198.51.100.{i}"}
        for i in range(6)
    ]
    df = make_df(rows)
    alerts = detectors.detect_failed_login_spikes(df, threshold=5, window_minutes=10)
    assert len(alerts) == 1
    assert alerts[0]["host"] == "web01"
    assert alerts[0]["severity"] == "Medium"


def test_run_all_detectors_on_empty_df():
    df = make_df([])
    assert detectors.run_all_detectors(df) == []
