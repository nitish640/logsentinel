"""Detection engine: explainable rules (with MITRE ATT&CK mapping) + an IsolationForest anomaly layer."""
import re
import sqlite3
import warnings
from collections import Counter

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .pipeline import DB

warnings.filterwarnings("ignore", message="This pattern is interpreted as a regular expression")

MITRE = {
    "SSH_BRUTE_FORCE": "T1110.001 Password Guessing",
    "LOW_AND_SLOW_BRUTE_FORCE": "T1110 Brute Force",
    "PASSWORD_SPRAYING": "T1110.003 Password Spraying",
    "SSH_COMPROMISE": "T1078 Valid Accounts",
    "WEB_ATTACK_PAYLOAD": "T1190 Exploit Public-Facing Application",
    "WEB_SCANNER": "T1595 Active Scanning",
    "ML_ANOMALY": "Unmapped (behavioural anomaly)",
}
PAYLOADS = {
    "sql_injection": re.compile(r"(?i)(union(%20|\+|\s)+select|(%27|')(%20|\+|\s)*or|or(%20|\+|\s)+1=1|sleep\(|%27--|'--)"),
    "path_traversal": re.compile(r"(?i)(\.\./|\.\.%2f|%2e%2e)"),
    "xss": re.compile(r"(?i)(<script|%3cscript|onerror=)"),
}


def max_in_window(times, seconds):
    t = np.sort(np.asarray(times, dtype="datetime64[s]").astype(np.int64))
    if t.size == 0:
        return 0
    left = np.searchsorted(t, t - seconds, side="right")
    return int((np.arange(t.size) - left + 1).max())


def max_distinct_users(df, seconds):
    df = df.sort_values("ts")
    ts = df["ts"].astype("datetime64[s]").astype(np.int64).to_numpy()
    users = df["user"].to_numpy()
    win, best, j = Counter(), 0, 0
    for i in range(len(ts)):
        win[users[i]] += 1
        while ts[i] - ts[j] > seconds:
            win[users[j]] -= 1
            if win[users[j]] == 0:
                del win[users[j]]
            j += 1
        best = max(best, len(win))
    return best


def rule_alerts(ev):
    out = []
    add = lambda ts, rule, sev, ip, detail: out.append(
        dict(ts=str(ts), rule=rule, severity=sev, ip=ip, detail=detail, mitre=MITRE[rule], engine="rule"))
    ssh = ev[ev.source == "ssh"]
    fails = ssh[ssh.outcome == "fail"]
    for ip, g in fails.groupby("ip"):
        peak = max_in_window(g["ts"], 60)
        if peak >= 10:
            add(g["ts"].min(), "SSH_BRUTE_FORCE", "high", ip, f"{peak} failed logins in 60s ({len(g)} total)")
        users = max_distinct_users(g, 600)
        # Low-and-slow brute force: 24h long-horizon counter. Catches
        # >=20 failures in 24h that never reach the 60s burst threshold
        # and involve few distinct users (else it is password spraying).
        day_peak = max_in_window(g["ts"], 24 * 3600)
        if day_peak >= 20 and peak < 10 and users < 8:
            add(g["ts"].min(), "LOW_AND_SLOW_BRUTE_FORCE", "medium", ip,
                f"{day_peak} failed logins in 24h (peak {peak} in 60s, "
                f"{users} distinct user(s) in 10 min)")
        if users >= 8 and peak < 10:
            add(g["ts"].min(), "PASSWORD_SPRAYING", "high", ip, f"{users} distinct usernames tried within 10 min")
    for _, s in ssh[ssh.outcome == "success"].iterrows():
        prior = fails[(fails.ip == s.ip) & (fails.ts < s.ts) & (fails.ts >= s.ts - pd.Timedelta(minutes=10))]
        if len(prior) >= 5:
            add(s.ts, "SSH_COMPROMISE", "critical", s.ip,
                f"successful login as '{s.user}' after {len(prior)} failures in 10 min")
    web = ev[ev.source == "web"]
    for ip, g in web.groupby("ip"):
        hits = {}
        for name, rx in PAYLOADS.items():
            m = g[g["path"].str.contains(rx, regex=True, na=False)]
            if len(m):
                hits[name] = m
        if hits:
            n = sum(len(v) for v in hits.values())
            first = min(v["ts"].min() for v in hits.values())
            add(first, "WEB_ATTACK_PAYLOAD", "high", ip, f"{n} malicious requests ({', '.join(hits)})")
        errs = g[g.status >= 400]
        peak = max_in_window(errs["ts"], 60) if len(errs) else 0
        if peak >= 20:
            add(errs["ts"].min(), "WEB_SCANNER", "medium", ip, f"{peak} HTTP 4xx responses in 60s")
    return out


def ml_alerts(ev, exclude_ips, contamination=0.02, bucket="5min"):
    """Per (ip, 5-min) behaviour profile -> IsolationForest. Catches what rules do not describe."""
    ev = ev.copy()
    ev["err"] = ((ev.outcome == "fail") | (ev.status.fillna(0) >= 400)).astype(int)
    ev["bucket"] = ev["ts"].dt.floor(bucket)
    f = ev.groupby(["ip", "bucket"]).agg(
        n=("ts", "size"), bytes=("bytes", "sum"), err=("err", "mean"),
        paths=("path", "nunique"), users=("user", "nunique")).reset_index()
    X = np.log1p(f[["n", "bytes", "paths", "users"]].to_numpy(float))
    X = np.column_stack([X, f["err"].to_numpy()])
    iso = IsolationForest(n_estimators=300, contamination=contamination, random_state=0).fit(X)
    # Noise floor: an anomaly alert needs real volume (>=10 events or >=1 MB in a bucket).
    f["flag"] = (iso.predict(X) == -1) & ((f["n"] >= 10) | (f["bytes"] >= 1_000_000))
    out = []
    for ip, g in f[f.flag].groupby("ip"):
        if ip in exclude_ips:
            continue
        row = g.sort_values("bytes", ascending=False).iloc[0]
        out.append(dict(ts=str(row.bucket), rule="ML_ANOMALY", severity="medium", ip=ip,
                        detail=f"unusual behaviour: {int(row.n)} events, {row.bytes/1e6:.1f} MB in 5 min",
                        mitre=MITRE["ML_ANOMALY"], engine="ml"))
    return out


def run(db=DB):
    con = sqlite3.connect(db)
    ev = pd.read_sql("SELECT * FROM events", con, parse_dates=["ts"])
    alerts = rule_alerts(ev)
    alerts += ml_alerts(ev, exclude_ips={a["ip"] for a in alerts})
    con.execute("DELETE FROM alerts")
    con.executemany("INSERT INTO alerts(ts,rule,severity,ip,detail,mitre,engine) VALUES(?,?,?,?,?,?,?)",
                    [(a["ts"], a["rule"], a["severity"], a["ip"], a["detail"], a["mitre"], a["engine"]) for a in alerts])
    con.commit()
    con.close()
    return alerts
