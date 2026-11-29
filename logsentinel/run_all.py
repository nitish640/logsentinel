"""End-to-end: generate logs -> ingest -> detect -> evaluate against ground truth."""
import json
import os
from pathlib import Path

from . import detect, generate_logs, pipeline


def main():
    if os.path.exists(pipeline.DB):
        os.remove(pipeline.DB)
    s, w, truth = generate_logs.generate()
    stats = pipeline.ingest("logs/auth.log", "logs/access.log")
    print("INGEST ", stats)
    alerts = detect.run()
    print(f"DETECT  {len(alerts)} alerts\n")
    for a in sorted(alerts, key=lambda x: x["ip"]):
        print(f"  {a['severity']:8} {a['rule']:20} {a['ip']:15} {a['detail']}")

    alerted = {a["ip"] for a in alerts}
    attackers = set(truth)
    caught = alerted & attackers
    false_pos = alerted - attackers
    import sqlite3
    all_ips = {r[0] for r in sqlite3.connect(pipeline.DB).execute("SELECT DISTINCT ip FROM events")}
    benign_ips = all_ips - attackers
    missed = {ip: truth[ip] for ip in attackers - alerted}
    result = {
        "attackers": len(attackers), "caught": len(caught),
        "recall": round(len(caught) / len(attackers), 3),
        "false_positive_ips": sorted(false_pos),
        "false_positive_rate": round(len(false_pos) / max(len(benign_ips), 1), 4),
        "missed": missed, "ingest": stats,
    }
    Path("evaluation.json").write_text(json.dumps(result, indent=2))
    print("\nEVALUATION", json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
