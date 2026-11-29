"""Live SOC-style dashboard. Run the detector in another terminal, then open http://localhost:5000"""
import json
from collections import Counter
from pathlib import Path

from flask import Flask, jsonify, send_from_directory

app = Flask(__name__)
ALERTS = Path("alerts.jsonl")
MODELS = Path("models")

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>NetGuard-AI</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0b1020;--card:#141b34;--txt:#e6ebff;--mut:#8b96c4;--b:#232c52}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:14px system-ui,sans-serif}
header{padding:16px 20px;border-bottom:1px solid var(--b);display:flex;justify-content:space-between}
h1{font-size:18px;margin:0}.dot{color:#3ddc97}
.grid{display:grid;gap:12px;padding:16px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
.card{background:var(--card);border:1px solid var(--b);border-radius:10px;padding:14px}
.big{font-size:28px;font-weight:700}.mut{color:var(--mut);font-size:12px}
.wrap{padding:0 16px 16px;display:grid;gap:12px;grid-template-columns:1fr}
@media(min-width:900px){.wrap{grid-template-columns:2fr 1fr}}
table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;text-align:left;border-bottom:1px solid var(--b);font-size:13px}
.sev{padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600}
.critical{background:#ff4d6d33;color:#ff6b86}.high{background:#ff9f4333;color:#ffb066}.medium{background:#ffd93d22;color:#ffe066}
.bar{height:10px;border-radius:5px;background:#2a6df4;margin:4px 0}
</style></head><body>
<header><h1>NetGuard-AI &middot; Intrusion Detection</h1><span class="dot">&#9679; live</span></header>
<div class="grid">
<div class="card"><div class="mut">Total alerts</div><div class="big" id="total">0</div></div>
<div class="card"><div class="mut">Critical</div><div class="big" id="crit">0</div></div>
<div class="card"><div class="mut">High</div><div class="big" id="high">0</div></div>
<div class="card"><div class="mut">Model accuracy</div><div class="big" id="acc">-</div></div>
</div>
<div class="wrap">
<div class="card"><b>Recent alerts</b><table><thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Conf.</th><th>Port</th></tr></thead><tbody id="rows"></tbody></table></div>
<div class="card"><b>Attack types</b><div id="types"></div></div>
</div>
<script>
async function tick(){
 const [a,m]=await Promise.all([fetch('/api/alerts').then(r=>r.json()),fetch('/api/metrics').then(r=>r.json())]);
 document.getElementById('total').textContent=a.total;
 document.getElementById('crit').textContent=a.by_severity.critical||0;
 document.getElementById('high').textContent=a.by_severity.high||0;
 if(m.accuracy)document.getElementById('acc').textContent=(m.accuracy*100).toFixed(1)+'%';
 document.getElementById('rows').innerHTML=a.recent.map(x=>`<tr title="${x.why}"><td>${x.time}</td><td>${x.type}</td><td><span class="sev ${x.severity}">${x.severity}</span></td><td>${x.confidence.toFixed(2)}</td><td>${x.dst_port}</td></tr>`).join('');
 const max=Math.max(1,...Object.values(a.by_type));
 document.getElementById('types').innerHTML=Object.entries(a.by_type).map(([k,v])=>`<div>${k} <span class="mut">${v}</span><div class="bar" style="width:${v/max*100}%"></div></div>`).join('');
}
tick();setInterval(tick,1500);
</script></body></html>"""


def read_alerts():
    if not ALERTS.exists():
        return []
    out = []
    for line in ALERTS.read_text().splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


@app.get("/")
def index():
    return PAGE


@app.get("/api/alerts")
def api_alerts():
    a = read_alerts()
    return jsonify({
        "total": len(a),
        "recent": a[-15:][::-1],
        "by_type": dict(Counter(x["type"] for x in a)),
        "by_severity": dict(Counter(x["severity"] for x in a)),
    })


@app.get("/api/metrics")
def api_metrics():
    p = MODELS / "metrics.json"
    return jsonify(json.loads(p.read_text()) if p.exists() else {})


@app.get("/models/<path:name>")
def model_files(name):
    return send_from_directory(MODELS.resolve(), name)


if __name__ == "__main__":
    app.run(port=5000)
