"""
SQLite persistence layer: schema init, event/alert inserts, and the query
helpers the dashboard reads from.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

import pandas as pd

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "db" / "schema.sql"


def get_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str, reset: bool = False) -> sqlite3.Connection:
    """Create the events/alerts tables if they don't exist. If reset=True, wipe them first."""
    conn = get_connection(db_path)
    if reset:
        conn.executescript("DROP TABLE IF EXISTS alerts; DROP TABLE IF EXISTS events;")
    conn.executescript(SCHEMA_PATH.read_text())
    conn.commit()
    return conn


def insert_events(conn: sqlite3.Connection, events_df: pd.DataFrame) -> int:
    if events_df.empty:
        return 0
    df = events_df.copy()
    df["ts"] = df["ts"].astype(str)
    df.to_sql("events", conn, if_exists="append", index=False)
    conn.commit()
    return len(df)


def insert_alerts(conn: sqlite3.Connection, alerts: list[dict]) -> int:
    if not alerts:
        return 0
    cols = [
        "rule_name", "severity", "username", "src_ip", "host",
        "window_start", "window_end", "event_count", "description", "related_event_ids",
    ]
    rows = [tuple(a.get(c) for c in cols) for a in alerts]
    placeholders = ", ".join("?" for _ in cols)
    conn.executemany(
        f"INSERT INTO alerts ({', '.join(cols)}) VALUES ({placeholders})", rows
    )
    conn.commit()
    return len(rows)


def load_events(conn: sqlite3.Connection) -> pd.DataFrame:
    df = pd.read_sql_query("SELECT * FROM events ORDER BY ts", conn)
    if not df.empty:
        df["ts"] = pd.to_datetime(df["ts"])
    return df


def load_alerts(conn: sqlite3.Connection, severity: Optional[str] = None) -> pd.DataFrame:
    query = "SELECT * FROM alerts"
    params: tuple = ()
    if severity and severity != "All":
        query += " WHERE severity = ?"
        params = (severity,)
    query += " ORDER BY created_at DESC"
    df = pd.read_sql_query(query, conn, params=params)
    if not df.empty:
        df["created_at"] = pd.to_datetime(df["created_at"])
    return df


# ---- Dashboard aggregate queries -------------------------------------------------

def query_totals(conn: sqlite3.Connection) -> dict:
    cur = conn.cursor()
    total_events = cur.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    failed = cur.execute(
        "SELECT COUNT(*) FROM events WHERE status = 'failure'"
    ).fetchone()[0]
    success = cur.execute(
        "SELECT COUNT(*) FROM events WHERE status = 'success'"
    ).fetchone()[0]
    total_alerts = cur.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    critical_alerts = cur.execute(
        "SELECT COUNT(*) FROM alerts WHERE severity = 'Critical'"
    ).fetchone()[0]
    return {
        "total_events": total_events,
        "failed_logins": failed,
        "successful_logins": success,
        "total_alerts": total_alerts,
        "critical_alerts": critical_alerts,
    }


def query_top_ips(conn: sqlite3.Connection, limit: int = 8) -> pd.DataFrame:
    return pd.read_sql_query(
        """
        SELECT src_ip, COUNT(*) AS event_count,
               SUM(CASE WHEN status = 'failure' THEN 1 ELSE 0 END) AS failed_count
        FROM events
        WHERE src_ip IS NOT NULL
        GROUP BY src_ip
        ORDER BY failed_count DESC, event_count DESC
        LIMIT ?
        """,
        conn,
        params=(limit,),
    )


def query_alerts_over_time(conn: sqlite3.Connection) -> pd.DataFrame:
    df = pd.read_sql_query(
        """
        SELECT date(created_at) AS day, severity, COUNT(*) AS alert_count
        FROM alerts
        GROUP BY day, severity
        ORDER BY day
        """,
        conn,
    )
    if not df.empty:
        df["day"] = pd.to_datetime(df["day"])
    return df


def query_user_risk_scores(conn: sqlite3.Connection, limit: int = 10) -> pd.DataFrame:
    weights = {"Low": 1, "Medium": 2, "High": 5, "Critical": 10}
    df = pd.read_sql_query(
        "SELECT username, severity FROM alerts WHERE username IS NOT NULL", conn
    )
    if df.empty:
        return pd.DataFrame(columns=["username", "risk_score", "alert_count"])
    df["weight"] = df["severity"].map(weights).fillna(0)
    grouped = (
        df.groupby("username")
        .agg(risk_score=("weight", "sum"), alert_count=("severity", "count"))
        .reset_index()
        .sort_values("risk_score", ascending=False)
        .head(limit)
    )
    return grouped


def query_recent_critical(conn: sqlite3.Connection, limit: int = 10) -> pd.DataFrame:
    df = pd.read_sql_query(
        """
        SELECT created_at, rule_name, severity, username, src_ip, host, description
        FROM alerts
        WHERE severity IN ('Critical', 'High')
        ORDER BY created_at DESC
        LIMIT ?
        """,
        conn,
        params=(limit,),
    )
    if not df.empty:
        df["created_at"] = pd.to_datetime(df["created_at"])
    return df
