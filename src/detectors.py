"""
Detection rules. Each rule takes the parsed events DataFrame and returns a list
of alert dicts matching the `alerts` table schema.

Time-window rules (brute force, failed-login spikes, sudo abuse) use a true
sliding window (pandas time-based `.rolling()`) rather than fixed clock bins,
and report the *peak* burst per entity as a single alert rather than one alert
per row — this keeps alert volume sane on top of catching bursts that straddle
bin boundaries.

`success_after_failures` is O(n^2) per source IP; fine at log-file scale, would
need a proper streaming window for high-volume production ingestion.
"""
from __future__ import annotations

import pandas as pd

FAILED_LOGIN_TYPES = {"ssh_failed", "ssh_invalid_user"}
SUDO_FAILURE_TYPES = {"sudo_denied", "sudo_auth_failure"}


def _scale_severity(count: float, threshold: float, high_mult=2, critical_mult=4) -> str:
    if count >= threshold * critical_mult:
        return "Critical"
    if count >= threshold * high_mult:
        return "High"
    if count >= threshold:
        return "Medium"
    return "Low"


def _mode_or_none(series: pd.Series):
    m = series.dropna().mode()
    return m.iat[0] if not m.empty else None


def detect_failed_login_spikes(
    df: pd.DataFrame, threshold: int = 15, window_minutes: int = 10
) -> list[dict]:
    """Flag hosts with a burst of failed logins, regardless of source IP (catches spraying)."""
    alerts = []
    failed = df[df["status"] == "failure"]
    failed = failed[failed["event_type"].isin(FAILED_LOGIN_TYPES)]
    for host, sub in failed.groupby("host"):
        s = sub.set_index("ts").sort_index()
        counts = pd.Series(1, index=s.index).rolling(f"{window_minutes}min").sum()
        peak = counts.max()
        if pd.isna(peak) or peak < threshold:
            continue
        peak_ts = counts.idxmax()
        alerts.append({
            "rule_name": "failed_login_spike",
            "severity": _scale_severity(peak, threshold),
            "username": None,
            "src_ip": None,
            "host": host,
            "window_start": (peak_ts - pd.Timedelta(minutes=window_minutes)).isoformat(),
            "window_end": peak_ts.isoformat(),
            "event_count": int(peak),
            "description": (
                f"{int(peak)} failed logins on {host} within {window_minutes} minutes "
                f"(threshold {threshold}) — possible spraying across multiple sources."
            ),
            "related_event_ids": None,
        })
    return alerts


def detect_brute_force_ips(
    df: pd.DataFrame, threshold: int = 5, window_minutes: int = 5
) -> list[dict]:
    """Flag single source IPs hammering logins within a short window."""
    alerts = []
    failed = df[df["status"] == "failure"]
    failed = failed[failed["event_type"].isin(FAILED_LOGIN_TYPES) & failed["src_ip"].notna()]
    for ip, sub in failed.groupby("src_ip"):
        s = sub.set_index("ts").sort_index()
        counts = pd.Series(1, index=s.index).rolling(f"{window_minutes}min").sum()
        peak = counts.max()
        if pd.isna(peak) or peak < threshold:
            continue
        peak_ts = counts.idxmax()
        alerts.append({
            "rule_name": "brute_force_by_ip",
            "severity": _scale_severity(peak, threshold),
            "username": None,
            "src_ip": ip,
            "host": _mode_or_none(sub["host"]),
            "window_start": (peak_ts - pd.Timedelta(minutes=window_minutes)).isoformat(),
            "window_end": peak_ts.isoformat(),
            "event_count": int(peak),
            "description": (
                f"{int(peak)} failed login attempts from {ip} within {window_minutes} "
                f"minutes (threshold {threshold})."
            ),
            "related_event_ids": None,
        })
    return alerts


def detect_success_after_failures(
    df: pd.DataFrame, fail_threshold: int = 3, window_minutes: int = 15
) -> list[dict]:
    """Flag a successful login preceded by several failures from the same IP — possible
    credential compromise or a brute force that eventually succeeded."""
    alerts = []
    relevant = df[
        df["event_type"].isin(FAILED_LOGIN_TYPES | {"ssh_success"}) & df["src_ip"].notna()
    ]
    for ip, sub in relevant.groupby("src_ip"):
        sub = sub.sort_values("ts")
        successes = sub[sub["event_type"] == "ssh_success"]
        for _, row in successes.iterrows():
            window_start = row["ts"] - pd.Timedelta(minutes=window_minutes)
            prior_failures = sub[
                (sub["ts"] >= window_start)
                & (sub["ts"] < row["ts"])
                & (sub["status"] == "failure")
            ]
            n_fail = len(prior_failures)
            if n_fail < fail_threshold:
                continue
            severity = "Critical" if n_fail >= fail_threshold * 2 else "High"
            alerts.append({
                "rule_name": "success_after_failures",
                "severity": severity,
                "username": row["username"],
                "src_ip": ip,
                "host": row["host"],
                "window_start": window_start.isoformat(),
                "window_end": row["ts"].isoformat(),
                "event_count": n_fail + 1,
                "description": (
                    f"Login for {row['username']} from {ip} succeeded after {n_fail} failed "
                    f"attempts in the preceding {window_minutes} minutes."
                ),
                "related_event_ids": None,
            })
    return alerts


def detect_off_hours_logins(
    df: pd.DataFrame, business_start: int = 9, business_end: int = 18
) -> list[dict]:
    """Flag successful logins outside the configured business-hours window (local log time)."""
    alerts = []
    success = df[df["event_type"] == "ssh_success"]
    off_hours = success[
        (success["ts"].dt.hour < business_start) | (success["ts"].dt.hour >= business_end)
    ]
    for _, row in off_hours.iterrows():
        alerts.append({
            "rule_name": "off_hours_login",
            "severity": "Medium",
            "username": row["username"],
            "src_ip": row["src_ip"],
            "host": row["host"],
            "window_start": None,
            "window_end": row["ts"].isoformat(),
            "event_count": 1,
            "description": (
                f"Successful login by {row['username']} from {row['src_ip']} at "
                f"{row['ts'].strftime('%Y-%m-%d %H:%M')} — outside business hours "
                f"({business_start:02d}:00-{business_end:02d}:00)."
            ),
            "related_event_ids": None,
        })
    return alerts


def detect_sudo_abuse(
    df: pd.DataFrame, threshold: int = 3, window_minutes: int = 10
) -> list[dict]:
    """Flag repeated denied/failed sudo attempts by a user — possible privilege escalation."""
    alerts = []
    sudo_fail = df[df["event_type"].isin(SUDO_FAILURE_TYPES) & df["username"].notna()]
    for user, sub in sudo_fail.groupby("username"):
        s = sub.set_index("ts").sort_index()
        counts = pd.Series(1, index=s.index).rolling(f"{window_minutes}min").sum()
        peak = counts.max()
        if pd.isna(peak) or peak < threshold:
            continue
        peak_ts = counts.idxmax()
        alerts.append({
            "rule_name": "sudo_privilege_escalation_attempts",
            "severity": _scale_severity(peak, threshold, high_mult=2, critical_mult=3),
            "username": user,
            "src_ip": None,
            "host": _mode_or_none(sub["host"]),
            "window_start": (peak_ts - pd.Timedelta(minutes=window_minutes)).isoformat(),
            "window_end": peak_ts.isoformat(),
            "event_count": int(peak),
            "description": (
                f"{int(peak)} denied/failed sudo attempts by {user} within {window_minutes} "
                f"minutes — possible privilege escalation attempt."
            ),
            "related_event_ids": None,
        })
    return alerts


DEFAULT_RULES = [
    detect_failed_login_spikes,
    detect_brute_force_ips,
    detect_success_after_failures,
    detect_off_hours_logins,
    detect_sudo_abuse,
]


def run_all_detectors(df: pd.DataFrame, config: dict | None = None) -> list[dict]:
    """Run every detection rule against `df`, keyed by function name in `config` for overrides."""
    config = config or {}
    alerts: list[dict] = []
    if df.empty:
        return alerts
    for rule in DEFAULT_RULES:
        kwargs = config.get(rule.__name__, {})
        alerts.extend(rule(df, **kwargs))
    return alerts
