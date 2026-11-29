"""Regex parsers that turn raw log lines into normalized event dicts."""
import re
from datetime import datetime, timezone

SSH_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+")
WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "[^"]*" "(?P<ua>[^"]*)"$')


def parse_ssh(line, year):
    m = SSH_RE.match(line)
    if not m:
        return None
    msg = m["msg"]
    f, ok = SSH_FAIL.search(msg), SSH_OK.search(msg)
    hit, outcome = (f, "fail") if f else (ok, "success") if ok else (None, None)
    if not hit:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    return {"ts": ts, "source": "ssh", "ip": hit["ip"], "user": hit["user"], "outcome": outcome,
            "method": None, "path": None, "status": None, "bytes": 0, "ua": None, "raw": line}


def parse_web(line, year=None):
    m = WEB_RE.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    status = int(m["status"])
    return {"ts": ts, "source": "web", "ip": m["ip"], "user": None,
            "outcome": "error" if status >= 400 else "ok", "method": m["method"], "path": m["path"],
            "status": status, "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]), "ua": m["ua"], "raw": line}
