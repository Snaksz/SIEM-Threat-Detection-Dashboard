import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.parser import parse_line  # noqa: E402

YEAR = 2024


def test_parses_failed_password():
    line = "Jul  1 03:14:22 web01 sshd[2211]: Failed password for admin from 203.0.113.7 port 51515 ssh2"
    row = parse_line(line, YEAR)
    assert row["event_type"] == "ssh_failed"
    assert row["status"] == "failure"
    assert row["username"] == "admin"
    assert row["src_ip"] == "203.0.113.7"
    assert row["port"] == 51515
    assert row["ts"].startswith("2024-07-01T03:14:22")


def test_parses_failed_password_invalid_user():
    line = "Jul  1 03:14:22 web01 sshd[2211]: Failed password for invalid user oracle from 198.51.100.9 port 40111 ssh2"
    row = parse_line(line, YEAR)
    assert row["event_type"] == "ssh_failed"
    assert row["username"] == "oracle"
    assert row["src_ip"] == "198.51.100.9"


def test_parses_accepted_password():
    line = "Jul  1 09:05:00 web01 sshd[3310]: Accepted password for alice from 10.0.0.15 port 51520 ssh2"
    row = parse_line(line, YEAR)
    assert row["event_type"] == "ssh_success"
    assert row["status"] == "success"
    assert row["username"] == "alice"
    assert row["src_ip"] == "10.0.0.15"


def test_parses_invalid_user():
    line = "Jul  1 03:14:20 web01 sshd[2211]: Invalid user oracle from 198.51.100.9 port 40111"
    row = parse_line(line, YEAR)
    assert row["event_type"] == "ssh_invalid_user"
    assert row["username"] == "oracle"


def test_parses_sudo_denied():
    line = "Jul  1 03:05:00 web01 sudo[4410]:    admin : command not allowed ;  TTY=pts/1 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/su -"
    row = parse_line(line, YEAR)
    assert row["event_type"] == "sudo_denied"
    assert row["username"] == "admin"
    assert row["command"] == "/bin/su -"


def test_parses_sudo_command():
    line = "Jul  1 09:10:00 web01 sudo[4001]:   bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"
    row = parse_line(line, YEAR)
    assert row["event_type"] == "sudo_command"
    assert row["status"] == "success"
    assert row["username"] == "bob"
    assert row["command"] == "/usr/bin/systemctl status nginx"


def test_unrecognized_message_is_other():
    line = "Jul  1 09:10:00 web01 systemd[1]: Started Session 12 of user bob."
    row = parse_line(line, YEAR)
    assert row["event_type"] == "other"


def test_blank_line_returns_none():
    assert parse_line("", YEAR) is None
    assert parse_line("   \n", YEAR) is None


def test_malformed_line_returns_none():
    assert parse_line("this is not a syslog line", YEAR) is None
