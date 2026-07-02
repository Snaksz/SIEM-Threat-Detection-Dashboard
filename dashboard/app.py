"""
Streamlit dashboard for the SIEM Threat Detection project.

Run with:  streamlit run dashboard/app.py
"""
from __future__ import annotations

import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import db, detectors, parser  # noqa: E402

DB_PATH = str(ROOT / "data" / "siem.db")
SAMPLE_LOG_PATH = ROOT / "data" / "sample_logs" / "auth.log"
GENERATOR_SCRIPT = ROOT / "data" / "generate_sample_logs.py"

# Colors: dataviz skill's validated status palette (severity is a state, not an
# identity) and fixed-order categorical/sequential ramps for magnitude series.
SEVERITY_COLORS = {
    "Low": "#0ca30c",
    "Medium": "#fab219",
    "High": "#ec835a",
    "Critical": "#d03b3b",
}
CATEGORICAL = ["#2a78d6", "#1baf7a", "#eda100", "#008300", "#4a3aa7", "#e34948", "#e87ba4", "#eb6834"]
SEQUENTIAL_BLUE = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]

RULE_RECOMMENDATIONS = {
    "failed_login_spike": (
        "Investigate the affected host for distributed password-spraying. Enable account "
        "lockout after repeated failures and put SSH access behind a bastion/VPN."
    ),
    "brute_force_by_ip": (
        "Block or rate-limit the offending IP at the firewall/WAF (e.g. fail2ban), and check "
        "whether the targeted accounts need a forced password rotation."
    ),
    "success_after_failures": (
        "Treat as a probable compromise: force an immediate password reset, review the "
        "account's recent sudo/command history, and require MFA for SSH going forward."
    ),
    "off_hours_login": (
        "Confirm the login was expected (on-call, travel). If not, disable the account "
        "pending verification and review time-based / conditional access restrictions."
    ),
    "sudo_privilege_escalation_attempts": (
        "Audit the user's sudoers entitlements against least privilege, and review the "
        "attempted commands for signs of lateral movement or data exfiltration prep."
    ),
}

st.set_page_config(page_title="SIEM Threat Detection Dashboard", layout="wide")


def build_detector_config(thresholds: dict) -> dict:
    return {
        "detect_failed_login_spikes": {
            "threshold": thresholds["spike_threshold"],
            "window_minutes": thresholds["spike_window"],
        },
        "detect_brute_force_ips": {
            "threshold": thresholds["brute_threshold"],
            "window_minutes": thresholds["brute_window"],
        },
        "detect_success_after_failures": {
            "fail_threshold": thresholds["success_fail_threshold"],
            "window_minutes": thresholds["success_window"],
        },
        "detect_off_hours_logins": {
            "business_start": thresholds["business_start"],
            "business_end": thresholds["business_end"],
        },
        "detect_sudo_abuse": {
            "threshold": thresholds["sudo_threshold"],
            "window_minutes": thresholds["sudo_window"],
        },
    }


def sidebar() -> dict:
    st.sidebar.header("Data source")
    source = st.sidebar.radio("Choose data", ["Use sample dataset", "Upload log file"])

    events_df = None
    if source == "Use sample dataset":
        days = st.sidebar.slider("Days of sample history", 3, 14, 6)
        if st.sidebar.button("Generate / regenerate sample log"):
            with st.spinner("Generating synthetic auth.log..."):
                subprocess.run(
                    [sys.executable, str(GENERATOR_SCRIPT), "--days", str(days),
                     "--output", str(SAMPLE_LOG_PATH)],
                    check=True,
                )
            st.sidebar.success(f"Generated {SAMPLE_LOG_PATH.name}")
        if SAMPLE_LOG_PATH.exists():
            events_df = ("path", str(SAMPLE_LOG_PATH), None)
        else:
            st.sidebar.info("No sample log yet — click Generate above.")
    else:
        uploaded = st.sidebar.file_uploader("Upload an auth.log-style file", type=["log", "txt"])
        year = st.sidebar.number_input("Log year (syslog timestamps omit it)", value=datetime.now().year)
        if uploaded is not None:
            text = uploaded.read().decode("utf-8", errors="replace")
            events_df = ("text", text, year)

    st.sidebar.header("Detection thresholds")
    with st.sidebar.expander("Tune rules", expanded=False):
        thresholds = {
            "spike_threshold": st.slider("Failed-login spike: min events", 5, 50, 15),
            "spike_window": st.slider("Failed-login spike: window (min)", 1, 30, 10),
            "brute_threshold": st.slider("Brute force per IP: min events", 2, 30, 5),
            "brute_window": st.slider("Brute force per IP: window (min)", 1, 30, 5),
            "success_fail_threshold": st.slider("Success-after-failures: min prior failures", 1, 15, 3),
            "success_window": st.slider("Success-after-failures: window (min)", 1, 60, 15),
            "business_start": st.slider("Business hours start", 0, 12, 9),
            "business_end": st.slider("Business hours end", 12, 23, 18),
            "sudo_threshold": st.slider("Sudo abuse: min denied attempts", 1, 15, 3),
            "sudo_window": st.slider("Sudo abuse: window (min)", 1, 30, 10),
        }

    run_clicked = st.sidebar.button("Run analysis", type="primary")
    return {"source": events_df, "thresholds": thresholds, "run_clicked": run_clicked}


def run_pipeline(source, config: dict) -> tuple[int, int]:
    kind, payload, year = source
    if kind == "path":
        events_df = parser.parse_file(payload, year=year)
    else:
        events_df = parser.parse_text(payload, year=year)

    conn = db.init_db(DB_PATH, reset=True)
    try:
        n_events = db.insert_events(conn, events_df)
        alerts = detectors.run_all_detectors(events_df, config=config)
        n_alerts = db.insert_alerts(conn, alerts)
    finally:
        conn.close()
    return n_events, n_alerts


def style_severity(val: str) -> str:
    color = SEVERITY_COLORS.get(val, "#898781")
    return f"background-color: {color}; color: white; font-weight: 600;"


def render_dashboard() -> None:
    conn = db.get_connection(DB_PATH)
    totals = db.query_totals(conn)

    st.subheader("Overview")
    cols = st.columns(5)
    cols[0].metric("Total events", f"{totals['total_events']:,}")
    cols[1].metric("Failed logins", f"{totals['failed_logins']:,}")
    cols[2].metric("Successful logins", f"{totals['successful_logins']:,}")
    cols[3].metric("Total alerts", f"{totals['total_alerts']:,}")
    cols[4].metric("Critical alerts", f"{totals['critical_alerts']:,}")

    st.divider()
    left, right = st.columns(2)

    with left:
        st.subheader("Failed vs. successful logins")
        fig = go.Figure(
            data=[go.Bar(
                x=["Successful", "Failed"],
                y=[totals["successful_logins"], totals["failed_logins"]],
                marker_color=[SEVERITY_COLORS["Low"], SEVERITY_COLORS["Critical"]],
            )]
        )
        fig.update_layout(showlegend=False, yaxis_title="Events", height=360)
        st.plotly_chart(fig, width='stretch')

    with right:
        st.subheader("Top suspicious IPs")
        top_ips = db.query_top_ips(conn)
        if top_ips.empty:
            st.info("No source IPs recorded yet.")
        else:
            fig = px.bar(
                top_ips.sort_values("failed_count"),
                x="failed_count", y="src_ip", orientation="h",
                labels={"failed_count": "Failed events", "src_ip": "Source IP"},
                hover_data={"event_count": True},
                color_discrete_sequence=[CATEGORICAL[0]],
            )
            fig.update_layout(height=360)
            st.plotly_chart(fig, width='stretch')

    st.divider()
    left2, right2 = st.columns(2)

    with left2:
        st.subheader("Alerts over time")
        alerts_ts = db.query_alerts_over_time(conn)
        if alerts_ts.empty:
            st.info("No alerts generated yet.")
        else:
            fig = px.bar(
                alerts_ts, x="day", y="alert_count", color="severity",
                color_discrete_map=SEVERITY_COLORS,
                category_orders={"severity": ["Low", "Medium", "High", "Critical"]},
                labels={"alert_count": "Alerts", "day": "Date"},
            )
            fig.update_layout(height=360, legend_title_text="Severity")
            st.plotly_chart(fig, width='stretch')

    with right2:
        st.subheader("User risk scores")
        risk = db.query_user_risk_scores(conn)
        if risk.empty:
            st.info("No user-attributed alerts yet.")
        else:
            fig = px.bar(
                risk.sort_values("risk_score"),
                x="risk_score", y="username", orientation="h",
                color="risk_score", color_continuous_scale=SEQUENTIAL_BLUE,
                labels={"risk_score": "Risk score", "username": "User"},
                hover_data={"alert_count": True},
            )
            fig.update_layout(height=360, coloraxis_showscale=False)
            st.plotly_chart(fig, width='stretch')

    st.divider()
    st.subheader("Recent critical / high severity events")
    recent = db.query_recent_critical(conn)
    if recent.empty:
        st.info("No critical or high severity alerts yet.")
    else:
        st.dataframe(
            recent.style.map(style_severity, subset=["severity"]),
            width='stretch', hide_index=True,
        )

    st.divider()
    st.subheader("All alerts")
    severity_filter = st.selectbox("Filter by severity", ["All", "Critical", "High", "Medium", "Low"])
    alerts_df = db.load_alerts(conn, severity=severity_filter)
    if alerts_df.empty:
        st.info("No alerts match this filter.")
    else:
        st.dataframe(
            alerts_df.style.map(style_severity, subset=["severity"]),
            width='stretch', hide_index=True,
        )

    st.divider()
    st.subheader("Recommendations")
    all_alerts = db.load_alerts(conn)
    if all_alerts.empty:
        st.info("No alerts fired — nothing to recommend yet.")
    else:
        triggered_rules = all_alerts["rule_name"].unique().tolist()
        for rule in triggered_rules:
            if rule in RULE_RECOMMENDATIONS:
                st.markdown(f"- **{rule.replace('_', ' ')}** — {RULE_RECOMMENDATIONS[rule]}")

    conn.close()


def main() -> None:
    st.title("SIEM Log Analysis & Threat Detection Dashboard")
    st.caption(
        "A defensive mini-SIEM: parses SSH/sudo auth logs, flags brute force, credential "
        "compromise, off-hours access and privilege-escalation attempts, and scores user risk."
    )

    controls = sidebar()

    if controls["run_clicked"]:
        if controls["source"] is None:
            st.sidebar.error("Load a sample log or upload a file first.")
        else:
            with st.spinner("Parsing, storing, and running detection rules..."):
                config = build_detector_config(controls["thresholds"])
                n_events, n_alerts = run_pipeline(controls["source"], config)
            st.sidebar.success(f"Stored {n_events} events, generated {n_alerts} alerts.")

    if Path(DB_PATH).exists():
        conn = db.get_connection(DB_PATH)
        has_data = db.query_totals(conn)["total_events"] > 0
        conn.close()
        if has_data:
            render_dashboard()
            return

    st.info(
        "No data loaded yet. Use the sidebar to generate the sample dataset or upload a log "
        "file, then click **Run analysis**."
    )


if __name__ == "__main__":
    main()
