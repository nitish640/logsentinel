"""ETL: raw logs -> parsed/normalized events -> SQLite (idempotent, deduplicated)."""
import hashlib
import sqlite3
from pathlib import Path

from .parser import parse_ssh, parse_web

DB = "siem.db"
SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id TEXT PRIMARY KEY, ts TEXT, source TEXT, ip TEXT, user TEXT, outcome TEXT,
  method TEXT, path TEXT, status INTEGER, bytes INTEGER, ua TEXT, raw TEXT);
CREATE INDEX IF NOT EXISTS idx_ip_ts ON events(ip, ts);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, rule TEXT, severity TEXT, ip TEXT,
  detail TEXT, mitre TEXT, engine TEXT);
"""
COLS = ["id", "ts", "source", "ip", "user", "outcome", "method", "path", "status", "bytes", "ua", "raw"]


def connect(db=DB):
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    return con


def ingest(auth_log, access_log, db=DB, year=2026):
    con = connect(db)
    stats = {"lines": 0, "parsed": 0, "skipped": 0, "inserted": 0}
    rows = []
    for path, parser in ((auth_log, parse_ssh), (access_log, parse_web)):
        for line in Path(path).read_text().splitlines():
            if not line.strip():
                continue
            stats["lines"] += 1
            ev = parser(line, year)
            if ev is None:
                stats["skipped"] += 1
                continue
            stats["parsed"] += 1
            ev["id"] = hashlib.sha1(ev["raw"].encode()).hexdigest()
            ev["ts"] = ev["ts"].isoformat(sep=" ")
            rows.append(tuple(ev[c] for c in COLS))
    before = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    con.executemany(f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * len(COLS))})", rows)
    con.commit()
    stats["inserted"] = con.execute("SELECT COUNT(*) FROM events").fetchone()[0] - before
    con.close()
    return stats
