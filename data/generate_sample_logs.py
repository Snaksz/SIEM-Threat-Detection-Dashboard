"""
Generates a synthetic Linux auth.log covering ~N days of activity: normal
employee logins, background bot scanning noise, a brute-force attack that
eventually compromises a weak account, follow-on privilege-escalation
attempts, and one off-hours login. Deterministic (seeded) so the story is
reproducible.

All "attacker" IPs use IANA documentation ranges (RFC 5737 / TEST-NET), not
real addresses. This is entirely synthetic — no real systems are involved.

Usage:
    python data/generate_sample_logs.py --days 6 --output data/sample_logs/auth.log
"""
from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta

HOST = "web01"
USERS = ["alice", "bob", "carol", "dave", "erin"]
INTERNAL_IPS = {
    "alice": "10.0.0.15",
    "bob": "10.0.0.22",
    "carol": "10.0.0.31",
    "dave": "10.0.0.44",
    "erin": "10.0.0.58",
}
ADMIN_USER = "admin"
ADMIN_IP = "10.0.0.5"
SCAN_USERS = ["oracle", "test", "postgres", "git", "ubuntu", "deploy", "www-data", "support", "administrator"]
ATTACKER_IP = "203.0.113.7"
NOISE_IPS_OCTETS = (198, 51, 100)  # TEST-NET-2 (198.51.100.0/24)


def fmt(ts: datetime, process: str, pid: int, message: str) -> str:
    return f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')} {HOST} {process}[{pid}]: {message}"


def add(lines: list, ts: datetime, process: str, pid: int, message: str) -> None:
    lines.append((ts, fmt(ts, process, pid, message)))


def normal_day(lines: list, day: datetime) -> None:
    for user in USERS:
        if random.random() >= 0.85:
            continue
        hour, minute = random.randint(9, 17), random.randint(0, 59)
        ts = day.replace(hour=hour, minute=minute, second=random.randint(0, 59))
        ip = INTERNAL_IPS[user]
        pid = random.randint(1000, 9999)
        if random.random() < 0.15:  # occasional typo before success
            fail_ts = ts - timedelta(seconds=random.randint(5, 20))
            add(lines, fail_ts, "sshd", pid,
                f"Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
        add(lines, ts, "sshd", pid,
            f"Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
        if random.random() < 0.3:  # routine sudo usage, not a threat
            sudo_ts = ts + timedelta(minutes=random.randint(1, 120))
            add(lines, sudo_ts, "sudo", pid + 1,
                f"  {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx")


def background_scans(lines: list, day_start: datetime, count: int = 8) -> None:
    """Low-grade internet background noise: bots probing for common usernames."""
    for _ in range(count):
        ts = day_start + timedelta(seconds=random.randint(0, 86399))
        ip = f"{NOISE_IPS_OCTETS[0]}.{NOISE_IPS_OCTETS[1]}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        user = random.choice(SCAN_USERS)
        pid = random.randint(1000, 9999)
        add(lines, ts, "sshd", pid, f"Invalid user {user} from {ip} port {random.randint(40000, 60000)}")
        add(lines, ts + timedelta(seconds=1), "sshd", pid,
            f"Failed password for invalid user {user} from {ip} port {random.randint(40000, 60000)} ssh2")


def brute_force_and_compromise(lines: list, attack_start: datetime) -> datetime:
    """A single external IP hammers usernames, eventually guesses admin's weak password."""
    ts = attack_start
    pid = random.randint(1000, 9999)
    attempted = random.sample(SCAN_USERS, 5) + [ADMIN_USER, ADMIN_USER, ADMIN_USER]
    for user in attempted:
        for _ in range(random.randint(1, 3)):
            prefix = "" if user == ADMIN_USER else "invalid user "
            add(lines, ts, "sshd", pid,
                f"Failed password for {prefix}{user} from {ATTACKER_IP} port {random.randint(40000, 60000)} ssh2")
            ts += timedelta(seconds=random.randint(3, 12))
    add(lines, ts, "sshd", pid,
        f"Accepted password for {ADMIN_USER} from {ATTACKER_IP} port {random.randint(40000, 60000)} ssh2")
    return ts


def post_compromise_privesc(lines: list, compromise_ts: datetime) -> None:
    """Attacker, now holding admin's ssh session, tries (and fails) to escalate privileges."""
    pid = random.randint(1000, 9999)
    ts = compromise_ts + timedelta(seconds=30)
    denied_cmds = [
        "/usr/sbin/visudo",
        "/bin/su -",
        "/usr/bin/passwd root",
        "/usr/sbin/useradd backdoor",
        "/bin/cat /etc/shadow",
    ]
    for cmd in denied_cmds:
        add(lines, ts, "sudo", pid,
            f"   {ADMIN_USER} : command not allowed ;  TTY=pts/1 ; PWD=/home/{ADMIN_USER} ; USER=root ; COMMAND={cmd}")
        ts += timedelta(seconds=random.randint(10, 40))


def off_hours_login(lines: list, day: datetime) -> None:
    user = "carol"
    ts = day.replace(hour=2, minute=17, second=0)
    ip = INTERNAL_IPS[user]
    pid = random.randint(1000, 9999)
    add(lines, ts, "sshd", pid,
        f"Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")


def generate(days: int, seed: int) -> list:
    random.seed(seed)
    lines: list = []
    now = datetime.now().replace(microsecond=0)
    start_day = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0)

    attack_day_offset = max(1, days // 2)  # attack happens partway through the window
    attack_day = start_day + timedelta(days=attack_day_offset)
    off_hours_day = start_day + timedelta(days=min(days - 1, attack_day_offset + 1))

    for i in range(days):
        day = start_day + timedelta(days=i)
        normal_day(lines, day)
        background_scans(lines, day)

    compromise_ts = brute_force_and_compromise(
        lines, attack_day.replace(hour=3, minute=2, second=10)
    )
    post_compromise_privesc(lines, compromise_ts)
    off_hours_login(lines, off_hours_day)

    lines.sort(key=lambda t: t[0])
    return [line for _, line in lines]


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate a synthetic auth.log with an embedded attack scenario.")
    ap.add_argument("--days", type=int, default=6, help="Number of days of log history to generate")
    ap.add_argument("--output", default="data/sample_logs/auth.log", help="Output log file path")
    ap.add_argument("--seed", type=int, default=42, help="Random seed, for reproducibility")
    args = ap.parse_args()

    log_lines = generate(args.days, args.seed)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")

    print(f"Wrote {len(log_lines)} log lines to {args.output}")
    print("Scenario: normal daily logins, background scan noise, a brute-force attack against")
    print("'admin' from 203.0.113.7 that succeeds, follow-on sudo privilege-escalation attempts,")
    print("and one off-hours login by 'carol'.")


if __name__ == "__main__":
    main()
