# SIEM Log Analysis & Threat Detection Dashboard

A mini-SIEM (Security Information and Event Management) tool that parses
Linux SSH/sudo authentication logs, stores them in SQL, runs rule-based
threat detection, and visualizes alerts in an interactive dashboard.

**Defensive / educational only.** Everything here runs against a synthetic,
locally generated log file (or a log file you provide) — nothing in this repo
scans, attacks, or connects to any external system. All "attacker" IPs used
in the sample dataset come from IANA's reserved documentation ranges
(RFC 5737), not real hosts.

## Why this project

Blue-team / SOC analyst work is largely: get logs into structured form,
apply detection logic, triage by severity, and turn findings into concrete
remediation. This project implements that full loop end to end — log parsing,
a relational schema, detection engineering, and an analyst-facing dashboard —
on a dataset small enough to read and verify by hand.

## Architecture

```
auth.log ──▶ src/parser.py ──▶ pandas DataFrame ──▶ src/db.py ──▶ SQLite (events)
                                        │
                                        ▼
                              src/detectors.py (5 rules)
                                        │
                                        ▼
                              src/db.py ──▶ SQLite (alerts)
                                        │
                                        ▼
                          dashboard/app.py (Streamlit + Plotly)
```

`src/ingest.py` wires the left half into a CLI pipeline; `dashboard/app.py`
wires the whole thing into an interactive app (it can also ingest an uploaded
file directly, without the CLI).

## Folder structure

```
SIEM-Threat-Detection-Dashboard/
├── README.md
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── RESUME_BULLETS.md
├── db/
│   └── schema.sql              # events + alerts tables
├── data/
│   ├── generate_sample_logs.py # synthetic auth.log generator
│   └── sample_logs/
│       └── auth.log            # generated sample dataset (attack scenario embedded)
├── src/
│   ├── parser.py                # syslog regex parser -> DataFrame
│   ├── db.py                    # SQLite init/insert/query helpers
│   ├── detectors.py              # 5 detection rules + severity scoring
│   └── ingest.py                 # CLI: parse -> store -> detect -> alert
├── dashboard/
│   └── app.py                    # Streamlit dashboard
├── tests/
│   ├── test_parser.py
│   └── test_detectors.py
└── screenshots/
    └── README.md                 # how to capture + where to place dashboard screenshots
```

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Quick start

**Option A — dashboard only (recommended):**

```bash
streamlit run dashboard/app.py
```

In the sidebar: click **Generate / regenerate sample log**, then **Run
analysis**. Or switch to "Upload log file" to analyze your own
`auth.log`-style file (specify the log's year — classic syslog timestamps
omit it).

**Option B — CLI pipeline:**

```bash
python data/generate_sample_logs.py --days 6 --output data/sample_logs/auth.log
python -m src.ingest --log-file data/sample_logs/auth.log --db data/siem.db --reset
streamlit run dashboard/app.py   # reads the same data/siem.db
```

**Option C — Docker:**

```bash
docker compose up --build
# open http://localhost:8501, then generate/run analysis from the sidebar
```

## Sample dataset

`data/generate_sample_logs.py` produces a deterministic (seeded), realistic
`auth.log` covering several days, with a narrative built in:

- Normal daily SSH logins for 5 employees from internal IPs, with routine
  `sudo` usage and occasional password typos.
- Background "internet noise" — bots probing for common usernames
  (`oracle`, `test`, `postgres`, ...) from scattered IPs, low-volume enough
  not to trigger alerts (realistic false-positive-free noise).
- A brute-force attack from a single external IP (`203.0.113.7`, an RFC 5737
  documentation address) that tries several usernames and eventually guesses
  the `admin` account's weak password.
- Post-compromise privilege-escalation attempts: the attacker's session
  tries several `sudo` commands (`visudo`, `su -`, reading `/etc/shadow`,
  ...) that all get denied.
- One legitimate but off-hours login (02:17 AM) by a real employee.

This exercises all five detection rules without needing a real dataset.

## Detection rules

| Rule | Function | What it catches | Default threshold |
|---|---|---|---|
| Failed-login spike | `detect_failed_login_spikes` | A burst of failed logins on one host, from any mix of IPs (e.g. password spraying) | 15 failures / 10 min |
| Brute force by IP | `detect_brute_force_ips` | One source IP hammering login attempts | 5 failures / 5 min |
| Success after failures | `detect_success_after_failures` | A login that succeeds right after several failures from the same IP — likely compromise | 3+ prior failures / 15 min |
| Off-hours login | `detect_off_hours_logins` | Successful login outside business hours | outside 09:00–18:00 |
| Sudo / privilege escalation | `detect_sudo_abuse` | Repeated denied/failed `sudo` attempts by one user | 3 denials / 10 min |

All thresholds are adjustable from the dashboard sidebar (or by passing a
`config` dict to `detectors.run_all_detectors`). Severity (Low/Medium/High/
Critical) scales with how far a burst exceeds its threshold — see
`_scale_severity` in `src/detectors.py`.

**Implementation notes / known simplifications** (worth knowing, called out
rather than hidden):
- Time-window rules use a true sliding window (pandas time-based
  `.rolling()`), and each burst is reported once, as its peak — not one
  alert per row.
- Classic syslog timestamps have no year; the parser anchors to a supplied
  `--year` (default: current year). Real SIEMs handle this via file rotation
  metadata or a structured log format (e.g. journald, CEF, JSON).
- `detect_success_after_failures` is O(n²) per source IP — fine at log-file
  scale; a production pipeline would use a streaming/incremental window.

## Database schema

Two tables (`db/schema.sql`): `events` (every parsed log line) and `alerts`
(rule-generated findings, severity-tagged, with `related_event_ids` for
drill-down). See the file for full column definitions and indexes.

## Dashboard

- **Overview**: total events, failed vs. successful logins, total/critical
  alert counts.
- **Failed vs. successful logins**, **top suspicious IPs**.
- **Alerts over time**, stacked by severity.
- **User risk scores** — weighted sum of each user's alerts
  (Critical=10, High=5, Medium=2, Low=1).
- **Recent critical/high events** and a filterable **all-alerts** table.
- **Recommendations** — auto-generated, tied to whichever rules actually
  fired (see below).

Chart colors follow a validated, colorblind-safe palette: severity uses a
fixed status palette (never reused for anything else), single-series
magnitude charts use one sequential hue, and multi-series charts keep a
fixed categorical hue order.

## Screenshots

_Add screenshots after running the app locally — see `screenshots/README.md`
for exact steps._

```
![Overview](screenshots/overview.png)
![Top suspicious IPs](screenshots/top-ips.png)
![Alerts over time](screenshots/alerts-over-time.png)
![User risk scores](screenshots/user-risk.png)
![Alerts table](screenshots/alerts-table.png)
```

## Security & business recommendations

These are the general, rule-linked mitigations the dashboard also surfaces
per finding:

- **Brute force / spraying** → rate-limit or block offending IPs (fail2ban,
  WAF/firewall rule), and force password rotation for targeted accounts.
- **Success after failures** → treat as a likely compromise: reset the
  credential immediately, review the account's subsequent activity, and
  require MFA for remote access going forward.
- **Off-hours logins** → verify against on-call/travel schedules; if
  unexpected, suspend the account pending investigation and consider
  time-based or conditional access policies.
- **Sudo / privilege-escalation attempts** → audit the user's sudoers
  entitlements against least privilege, and review exactly which commands
  were attempted for signs of lateral movement.
- **Program-level**: centralize authentication logs off-host (so an attacker
  can't tamper with the evidence), enable MFA everywhere feasible, and treat
  alert volume as a signal to revisit thresholds — too many low-value alerts
  causes analyst fatigue and real incidents get missed.

## Testing

```bash
pytest
```

## Possible extensions

- Windows Event Log (EVTX/XML) and cloud provider (AWS CloudTrail, Azure AD
  sign-in logs) parsers alongside the Linux auth.log one.
- Persist a rolling baseline per user/IP instead of fixed thresholds
  (statistical/ML anomaly scoring).
- Alert deduplication/suppression windows and a "false positive" feedback
  loop that reduces future noise from the same source.
- Swap SQLite for PostgreSQL (`db/schema.sql` is portable SQL) for
  concurrent multi-user ingestion.
