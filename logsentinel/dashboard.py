"""SOC dashboard over the SIEM database. Run:  python -m logsentinel.dashboard  -> http://localhost:5001"""
import sqlite3
from flask import Flask, jsonify

from .pipeline import DB

app = Flask(__name__)

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>LogSentinel</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
:root{--bg:#0d1117;--card:#161b22;--b:#30363d;--t:#e6edf3;--m:#8b949e}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t);font:14px system-ui,sans-serif}
header{padding:14px 18px;border-bottom:1px solid var(--b)}h1{margin:0;font-size:18px}
.g{display:grid;gap:12px;padding:14px;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}
.c{background:var(--card);border:1px solid var(--b);border-radius:10px;padding:14px}
.big{font-size:26px;font-weight:700}.m{color:var(--m);font-size:12px}
.w{padding:0 14px 14px;display:grid;gap:12px}@media(min-width:900px){.w{grid-template-columns:2fr 1fr}}
table{width:100%;border-collapse:collapse}td,th{padding:6px;text-align:left;border-bottom:1px solid var(--b);font-size:12.5px}
.s{padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600}
.critical{background:#f8514933;color:#ff7b72}.high{background:#db6d2833;color:#ffa657}.medium{background:#d2992233;color:#e3b341}
.bar{height:8px;border-radius:4px;background:#388bfd;margin:3px 0 8px}
</style></head><body><header><h1>LogSentinel &middot; Mini SIEM</h1></header>
<div class="g"><div class="c"><div class="m">Events ingested</div><div class="big" id="ev">0</div></div>
<div class="c"><div class="m">Alerts</div><div class="big" id="al">0</div></div>
<div class="c"><div class="m">Critical</div><div class="big" id="cr">0</div></div>
<div class="c"><div class="m">Attacker IPs</div><div class="big" id="ips">0</div></div></div>
<div class="w"><div class="c"><b>Alerts</b><table><thead><tr><th>Severity</th><th>Rule</th><th>Source IP</th><th>Detail</th><th>MITRE</th></tr></thead><tbody id="rows"></tbody></table></div>
<div class="c"><b>Alerts by rule</b><div id="by" style="margin-top:8px"></div><b>Top talkers</b><div id="top" style="margin-top:8px"></div></div></div>
<script>
fetch('/api/summary').then(r=>r.json()).then(d=>{
 ev.textContent=d.events;al.textContent=d.alerts.length;
 cr.textContent=d.alerts.filter(a=>a.severity=='critical').length;
 ips.textContent=new Set(d.alerts.map(a=>a.ip)).size;
 rows.innerHTML=d.alerts.map(a=>`<tr><td><span class="s ${a.severity}">${a.severity}</span></td><td>${a.rule}</td><td>${a.ip}</td><td>${a.detail}</td><td>${a.mitre}</td></tr>`).join('');
 const bar=(o)=>{const m=Math.max(1,...Object.values(o));return Object.entries(o).map(([k,v])=>`<div>${k} <span class="m">${v}</span><div class="bar" style="width:${v/m*100}%"></div></div>`).join('')};
 by.innerHTML=bar(d.by_rule);top.innerHTML=bar(d.top_ips);});
</script></body></html>"""


@app.get("/")
def index():
    return PAGE


@app.get("/api/summary")
def summary():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    alerts = [dict(r) for r in con.execute(
        "SELECT * FROM alerts ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, ts")]
    by_rule = {}
    for a in alerts:
        by_rule[a["rule"]] = by_rule.get(a["rule"], 0) + 1
    top = {r[0]: r[1] for r in con.execute("SELECT ip, COUNT(*) c FROM events GROUP BY ip ORDER BY c DESC LIMIT 8")}
    events = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    con.close()
    return jsonify(events=events, alerts=alerts, by_rule=by_rule, top_ips=top)


if __name__ == "__main__":
    app.run(port=5001)
