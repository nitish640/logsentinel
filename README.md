# LogSentinel: Mini SIEM Pipeline (Data Engineering + Security + ML)

A small end-to-end SIEM: raw server logs go in, normalized events land in a database, detections come out with MITRE ATT&CK mapping, and a dashboard shows them.

```
auth.log (sshd) ─┐                                      ┌─> explainable rules ─┐
                 ├─> regex parsers ─> normalize ─> SQLite ─┤                     ├─> alerts table ─> Flask dashboard
access.log (nginx)┘   (skips bad lines, dedupes by hash)   └─> IsolationForest ───┘   (+ evaluation vs ground truth)
```

## What it does

| Layer | Details |
|---|---|
| **Ingest / ETL** | Parses sshd and nginx logs, normalizes to one schema, counts and skips corrupt lines, idempotent loads (SHA-1 dedupe, re-running never double-counts) |
| **Rule detections** | SSH brute force (rate in a 60s window), low-and-slow brute force (>=20 failures in 24h, peak <10 in 60s, <8 distinct users), password spraying (distinct usernames in 10 min), compromise (success after many failures), SQLi / path traversal / XSS payloads, web scanners (4xx burst) |
| **ML detection** | IsolationForest on per-IP, per-5-minute behaviour profiles (volume, bytes, error ratio, path and user diversity). Finds anomalies the rules don't describe, such as data exfiltration |
| **MITRE mapping** | Each alert is tagged with an ATT&CK technique |
| **Evaluation** | Compares alerts to injected ground truth (recall and false-positive rate) |
| **Dashboard** | Alerts by severity, rule and top talkers |

## Run

```bash
pip install -r requirements.txt
python -m logsentinel.run_all      # generate logs, ingest, detect, evaluate
python -m logsentinel.dashboard    # http://localhost:5001
```

To use your own logs, replace `logs/auth.log` and `logs/access.log` with real files (standard sshd and nginx combined format) and call `pipeline.ingest()` then `detect.run()`.

## Results (read this honestly)

On the synthetic 2-hour dataset (8 injected attackers, about 1,900 events): **8 of 8 attackers caught (recall 1.0), 0 false-positive IPs**.

- Caught by rules: SSH brute force, password spraying, low-and-slow brute force, compromise after brute force, SQL injection, path traversal, scanner.
- Caught only by the ML layer: data exfiltration (normal-looking requests, abnormal volume). The rules don't cover it.
- **Low-and-slow brute force** (1 attempt per 5 minutes) is now caught by the 24h long-horizon counter (>=20 failures in 24h, peak <10 in 60s, <8 distinct users).

Caveats:
- The data is synthetic, so these numbers show the pipeline works, not real-world accuracy.
- The ML layer first produced false positives on internal users who mistyped a password. I added a minimum-activity floor (at least 10 events or 1 MB per 5-minute bucket). That threshold was chosen after seeing the data, so on real traffic it would need re-tuning.

## Roadmap

- [ ] Replace the file reader with a streaming source (Kafka / Filebeat) and PostgreSQL
- [x] Long-horizon rules for low-and-slow attacks
- [ ] GeoIP enrichment and threat-intel IP reputation
- [ ] Alert delivery (Slack/email) and a dry-run auto-block hook
- [ ] Test on real public log datasets (e.g. Loghub)

## Layout

```
logsentinel/
  generate_logs.py  synthetic logs + ground truth
  parser.py         sshd / nginx regex parsers
  pipeline.py       ETL into SQLite
  detect.py         rules + IsolationForest
  run_all.py        end-to-end run + evaluation
  dashboard.py      Flask dashboard
```
