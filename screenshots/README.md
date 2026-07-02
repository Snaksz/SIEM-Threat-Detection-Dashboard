# Screenshots

Add dashboard screenshots here once you've run the app locally, then reference
them from the root `README.md`. Suggested shots:

1. `overview.png` — top metrics row + failed vs. successful logins
2. `top-ips.png` — top suspicious IPs chart
3. `alerts-over-time.png` — alerts-over-time by severity
4. `user-risk.png` — user risk score ranking
5. `alerts-table.png` — the filterable alerts table with severity colors

To capture:

```bash
streamlit run dashboard/app.py
```

Then use your OS screenshot tool (or the browser's built-in one) on
`http://localhost:8501`, save PNGs into this folder, and update the
"Screenshots" section in the root README with `![](screenshots/overview.png)`
for each.
