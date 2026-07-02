"""
CLI pipeline: parse a log file -> store events in SQLite -> run detection rules
-> store alerts.

Usage:
    python -m src.ingest --log-file data/sample_logs/auth.log --db data/siem.db --reset
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import db, detectors, parser  # noqa: E402


def run_ingest(log_file: str, db_path: str, year: int | None = None, reset: bool = False) -> dict:
    events_df = parser.parse_file(log_file, year=year)

    conn = db.init_db(db_path, reset=reset)
    try:
        n_events = db.insert_events(conn, events_df)
        alerts = detectors.run_all_detectors(events_df)
        n_alerts = db.insert_alerts(conn, alerts)
    finally:
        conn.close()

    return {
        "log_file": log_file,
        "db_path": db_path,
        "lines_parsed": len(events_df),
        "events_stored": n_events,
        "alerts_generated": n_alerts,
        "severity_breakdown": _severity_breakdown(alerts),
    }


def _severity_breakdown(alerts: list[dict]) -> dict:
    breakdown = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for a in alerts:
        breakdown[a["severity"]] = breakdown.get(a["severity"], 0) + 1
    return breakdown


def main() -> None:
    ap = argparse.ArgumentParser(description="Parse an auth log, store events, run detectors.")
    ap.add_argument("--log-file", required=True, help="Path to the auth log file")
    ap.add_argument("--db", default="data/siem.db", help="SQLite database path")
    ap.add_argument("--year", type=int, default=None, help="Year to anchor syslog timestamps to (default: current year)")
    ap.add_argument("--reset", action="store_true", help="Drop and recreate tables before ingesting")
    args = ap.parse_args()

    summary = run_ingest(args.log_file, args.db, year=args.year, reset=args.reset)

    print(f"Parsed {summary['lines_parsed']} log lines from {summary['log_file']}")
    print(f"Stored {summary['events_stored']} events in {summary['db_path']}")
    print(f"Generated {summary['alerts_generated']} alerts:")
    for severity, count in summary["severity_breakdown"].items():
        print(f"  {severity:9s}: {count}")


if __name__ == "__main__":
    main()
