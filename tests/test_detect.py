"""Tests for detection rules in logsentinel.detect."""

import pandas as pd

from logsentinel.detect import MITRE, rule_alerts


def test_low_and_slow_brute_force():
    start = pd.Timestamp("2026-01-01")
    ev = pd.DataFrame(
        {
            "ts": [start + pd.Timedelta(minutes=5 * i) for i in range(24)],
            "source": ["ssh"] * 24,
            "outcome": ["fail"] * 24,
            "ip": ["203.0.113.10"] * 24,
            "user": ["admin"] * 24,
            "path": [None] * 24,
        }
    )
    alerts = rule_alerts(ev)
    rules = [a["rule"] for a in alerts]
    assert "LOW_AND_SLOW_BRUTE_FORCE" in rules
    assert "SSH_BRUTE_FORCE" not in rules
    assert "PASSWORD_SPRAYING" not in rules
    alert = next(a for a in alerts if a["rule"] == "LOW_AND_SLOW_BRUTE_FORCE")
    assert alert["ip"] == "203.0.113.10"
    assert alert["mitre"] == MITRE["LOW_AND_SLOW_BRUTE_FORCE"]
    assert "T1110" in alert["mitre"]
