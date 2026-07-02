# Resume bullet points

Pick 2-4 that best match the role you're applying for. Swap in real numbers
(log volume, alert counts) once you've run this against a larger dataset.

- Designed and built a mini-SIEM in Python that parses SSH/sudo authentication
  logs, persists structured events to SQLite, and applies five custom
  detection rules (brute force, credential compromise, privilege escalation,
  off-hours access, login spikes) to generate severity-scored alerts.
- Implemented time-window-based detection logic (sliding windows over
  timestamped events with pandas) to identify brute-force login attempts and
  privilege-escalation attempts from raw log data, reducing manual log review.
- Built an interactive Streamlit/Plotly analyst dashboard surfacing alert
  trends, top suspicious source IPs, and per-user risk scores, with
  configurable detection thresholds for tuning false-positive rates.
- Authored a normalized SQL schema (events/alerts) and reproducible log-parsing
  pipeline (regex-based syslog parser) supporting both file ingestion and
  ad hoc file uploads.
- Wrote a synthetic log generator to model realistic attacker behavior
  (password spraying, credential compromise, post-exploitation privilege
  escalation) for safe, repeatable detection-rule testing without touching
  production systems.
- Mapped detection findings to actionable, rule-specific incident-response
  recommendations (IP blocking, forced credential rotation, least-privilege
  audits), demonstrating SOC/blue-team analyst workflow end to end.

**Skills demonstrated:** Python, SQL (SQLite), Pandas, regex/log parsing,
detection engineering, Streamlit, Plotly, data visualization, Docker, pytest,
incident response fundamentals, blue-team/defensive security.
