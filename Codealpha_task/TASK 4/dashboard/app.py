"""
NIDS Dashboard — Flask web application for real-time alert visualisation.
Run: python dashboard/app.py
"""

import json
import os
import sys
import threading
import time
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta

from flask import Flask, jsonify, render_template_string

# Make sure src/ is importable
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from nids_engine import NIDS  # noqa: E402

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Global NIDS instance (runs in background thread)
# ---------------------------------------------------------------------------
nids = NIDS(
    rules_path=str(Path(__file__).parent.parent / "rules/rules.json"),
    dry_run=True,
    mode="simulate",
)

def _run_nids():
    """Run continuous simulation, looping so the dashboard stays live."""
    while True:
        nids.packet_count = 0
        nids.alert_manager.alerts.clear()
        nids.running = True
        nids.start_simulation(max_packets=500)
        time.sleep(2)  # brief pause between runs

threading.Thread(target=_run_nids, daemon=True).start()


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------
@app.route("/api/stats")
def api_stats():
    stats = nids.alert_manager.get_stats()
    stats["packets_analysed"] = nids.packet_count
    stats["blocked_ips"] = list(nids.response_engine.blocked_ips)
    stats["blocked_count"] = len(nids.response_engine.blocked_ips)
    return jsonify(stats)


@app.route("/api/alerts")
def api_alerts():
    alerts = nids.alert_manager.get_all()
    return jsonify(alerts[-100:])   # last 100


@app.route("/api/timeline")
def api_timeline():
    """Alerts bucketed into 5-second intervals for the timeline chart."""
    alerts = nids.alert_manager.get_all()
    buckets: dict[str, int] = defaultdict(int)
    for a in alerts:
        try:
            ts = datetime.fromisoformat(a["timestamp"])
            bucket = ts.strftime("%H:%M:%S")
            buckets[bucket] += 1
        except Exception:
            pass
    sorted_buckets = sorted(buckets.items())[-30:]   # last 30 buckets
    return jsonify({
        "labels": [b[0] for b in sorted_buckets],
        "counts": [b[1] for b in sorted_buckets],
    })


@app.route("/api/top_sources")
def api_top_sources():
    alerts = nids.alert_manager.get_all()
    counter: dict[str, int] = defaultdict(int)
    for a in alerts:
        counter[a.get("src_ip", "unknown")] += 1
    top = sorted(counter.items(), key=lambda x: x[1], reverse=True)[:10]
    return jsonify({"ips": [t[0] for t in top], "counts": [t[1] for t in top]})


# ---------------------------------------------------------------------------
# Dashboard HTML (single-file, self-contained)
# ---------------------------------------------------------------------------
HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NIDS Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.0/chart.umd.min.js"></script>
<style>
  :root {
    --bg: #0a0e1a;
    --surface: #111827;
    --border: #1e2a3a;
    --accent: #00d4ff;
    --accent2: #7c3aed;
    --danger: #ef4444;
    --warn: #f59e0b;
    --ok: #10b981;
    --text: #e2e8f0;
    --muted: #64748b;
    --font: 'Courier New', monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: var(--font);
         font-size: 13px; min-height: 100vh; }

  /* ── Header ── */
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 14px 24px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .logo { display: flex; align-items: center; gap: 10px; }
  .logo-icon {
    width: 32px; height: 32px; background: var(--accent);
    border-radius: 6px; display: flex; align-items: center;
    justify-content: center; font-size: 16px;
  }
  .logo h1 { font-size: 16px; letter-spacing: 3px; color: var(--accent); }
  .logo span { font-size: 10px; color: var(--muted); letter-spacing: 1px; }
  .live-badge {
    display: flex; align-items: center; gap: 6px;
    color: var(--ok); font-size: 11px; letter-spacing: 2px;
  }
  .pulse {
    width: 8px; height: 8px; border-radius: 50%; background: var(--ok);
    animation: pulse 1.4s infinite;
  }
  @keyframes pulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.5; transform: scale(1.3); }
  }
  .ts { font-size: 11px; color: var(--muted); }

  /* ── KPI Cards ── */
  .kpi-row {
    display: grid; grid-template-columns: repeat(4, 1fr);
    gap: 12px; padding: 16px 24px;
  }
  .kpi {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 16px;
    border-left: 3px solid var(--accent);
    transition: border-color .2s;
  }
  .kpi.danger  { border-left-color: var(--danger); }
  .kpi.warn    { border-left-color: var(--warn); }
  .kpi.ok      { border-left-color: var(--ok); }
  .kpi-label   { font-size: 10px; letter-spacing: 2px; color: var(--muted); margin-bottom: 6px; }
  .kpi-value   { font-size: 28px; font-weight: bold; letter-spacing: -1px; }
  .kpi-sub     { font-size: 10px; color: var(--muted); margin-top: 4px; }

  /* ── Charts grid ── */
  .charts { display: grid; grid-template-columns: 2fr 1fr 1fr;
            gap: 12px; padding: 0 24px 16px; }
  .chart-card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 16px;
  }
  .chart-title {
    font-size: 10px; letter-spacing: 2px; color: var(--muted);
    margin-bottom: 14px; text-transform: uppercase;
  }
  .chart-canvas { position: relative; height: 200px; }

  /* ── Alert Table ── */
  .table-section { padding: 0 24px 24px; }
  .table-header {
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 10px;
  }
  .table-title { font-size: 10px; letter-spacing: 2px; color: var(--muted); text-transform: uppercase; }
  .badge {
    font-size: 10px; padding: 2px 8px; border-radius: 3px;
    background: var(--border); color: var(--muted);
  }
  table { width: 100%; border-collapse: collapse; font-size: 11px; }
  th {
    text-align: left; padding: 8px 10px; font-size: 9px;
    letter-spacing: 2px; color: var(--muted);
    border-bottom: 1px solid var(--border); text-transform: uppercase;
  }
  td { padding: 8px 10px; border-bottom: 1px solid var(--border); }
  tr:hover td { background: rgba(255,255,255,.02); }
  .sev {
    display: inline-block; font-size: 9px; font-weight: bold;
    padding: 2px 6px; border-radius: 3px; letter-spacing: 1px;
  }
  .sev-CRITICAL { background: rgba(239,68,68,.2); color: #f87171; }
  .sev-HIGH     { background: rgba(245,158,11,.2); color: #fbbf24; }
  .sev-MEDIUM   { background: rgba(124,58,237,.2); color: #a78bfa; }
  .sev-LOW      { background: rgba(16,185,129,.2); color: #34d399; }

  @media (max-width: 900px) {
    .kpi-row { grid-template-columns: repeat(2, 1fr); }
    .charts  { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>

<header>
  <div class="logo">
    <div class="logo-icon">🛡</div>
    <div>
      <h1>NIDS</h1>
      <span>NETWORK INTRUSION DETECTION SYSTEM</span>
    </div>
  </div>
  <div class="live-badge"><div class="pulse"></div> LIVE</div>
  <div class="ts" id="clock"></div>
</header>

<!-- KPIs -->
<div class="kpi-row">
  <div class="kpi">
    <div class="kpi-label">PACKETS ANALYSED</div>
    <div class="kpi-value" id="kpi-packets">—</div>
    <div class="kpi-sub">this session</div>
  </div>
  <div class="kpi danger">
    <div class="kpi-label">TOTAL ALERTS</div>
    <div class="kpi-value" id="kpi-total">—</div>
    <div class="kpi-sub">all severities</div>
  </div>
  <div class="kpi warn">
    <div class="kpi-label">CRITICAL / HIGH</div>
    <div class="kpi-value" id="kpi-critical">—</div>
    <div class="kpi-sub">requires action</div>
  </div>
  <div class="kpi ok">
    <div class="kpi-label">IPS BLOCKED</div>
    <div class="kpi-value" id="kpi-blocked">—</div>
    <div class="kpi-sub">auto-response</div>
  </div>
</div>

<!-- Charts -->
<div class="charts">
  <div class="chart-card">
    <div class="chart-title">Alert Timeline</div>
    <div class="chart-canvas"><canvas id="timelineChart"></canvas></div>
  </div>
  <div class="chart-card">
    <div class="chart-title">By Severity</div>
    <div class="chart-canvas"><canvas id="severityChart"></canvas></div>
  </div>
  <div class="chart-card">
    <div class="chart-title">By Category</div>
    <div class="chart-canvas"><canvas id="categoryChart"></canvas></div>
  </div>
</div>

<!-- Alert Table -->
<div class="table-section">
  <div class="table-header">
    <div class="table-title">Recent Alerts</div>
    <div class="badge" id="alert-count">0 alerts</div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Time</th>
        <th>Severity</th>
        <th>Rule</th>
        <th>Name</th>
        <th>Category</th>
        <th>Source</th>
        <th>Destination</th>
        <th>Protocol</th>
      </tr>
    </thead>
    <tbody id="alert-table"></tbody>
  </table>
</div>

<script>
const SEV_COLORS = {
  CRITICAL: '#ef4444', HIGH: '#f59e0b', MEDIUM: '#7c3aed', LOW: '#10b981'
};

// ── Clock ──
function updateClock() {
  document.getElementById('clock').textContent = new Date().toUTCString();
}
setInterval(updateClock, 1000);
updateClock();

// ── Charts ──
const ctxTimeline  = document.getElementById('timelineChart').getContext('2d');
const ctxSeverity  = document.getElementById('severityChart').getContext('2d');
const ctxCategory  = document.getElementById('categoryChart').getContext('2d');

const timelineChart = new Chart(ctxTimeline, {
  type: 'line',
  data: { labels: [], datasets: [{
    label: 'Alerts', data: [],
    borderColor: '#00d4ff', backgroundColor: 'rgba(0,212,255,.08)',
    tension: 0.4, fill: true, pointRadius: 2,
  }]},
  options: {
    responsive: true, maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: {
      x: { ticks: { color: '#64748b', font: { size: 9 } },
           grid: { color: 'rgba(255,255,255,.04)' } },
      y: { ticks: { color: '#64748b', font: { size: 9 } },
           grid: { color: 'rgba(255,255,255,.04)' }, beginAtZero: true },
    }
  }
});

const severityChart = new Chart(ctxSeverity, {
  type: 'doughnut',
  data: { labels: ['CRITICAL','HIGH','MEDIUM','LOW'], datasets: [{
    data: [0,0,0,0],
    backgroundColor: ['#ef4444','#f59e0b','#7c3aed','#10b981'],
    borderColor: '#111827', borderWidth: 2,
  }]},
  options: {
    responsive: true, maintainAspectRatio: false,
    plugins: {
      legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 9 },
                boxWidth: 10, padding: 8 } }
    }
  }
});

const categoryChart = new Chart(ctxCategory, {
  type: 'bar',
  data: { labels: [], datasets: [{
    data: [],
    backgroundColor: 'rgba(124,58,237,.6)',
    borderColor: '#7c3aed',
    borderWidth: 1, borderRadius: 3,
  }]},
  options: {
    responsive: true, maintainAspectRatio: false, indexAxis: 'y',
    plugins: { legend: { display: false } },
    scales: {
      x: { ticks: { color: '#64748b', font: { size: 9 } },
           grid: { color: 'rgba(255,255,255,.04)' }, beginAtZero: true },
      y: { ticks: { color: '#94a3b8', font: { size: 9 } },
           grid: { display: false } },
    }
  }
});

// ── Data fetching ──
async function fetchStats() {
  const r = await fetch('/api/stats');
  const d = await r.json();
  document.getElementById('kpi-packets').textContent = (d.packets_analysed||0).toLocaleString();
  document.getElementById('kpi-total').textContent = (d.total||0).toLocaleString();
  const crit = (d.by_severity?.CRITICAL||0) + (d.by_severity?.HIGH||0);
  document.getElementById('kpi-critical').textContent = crit.toLocaleString();
  document.getElementById('kpi-blocked').textContent = (d.blocked_count||0).toLocaleString();

  const sev = d.by_severity || {};
  severityChart.data.datasets[0].data = [
    sev.CRITICAL||0, sev.HIGH||0, sev.MEDIUM||0, sev.LOW||0
  ];
  severityChart.update('none');

  const cat = d.by_category || {};
  const sorted = Object.entries(cat).sort((a,b) => b[1]-a[1]).slice(0,7);
  categoryChart.data.labels = sorted.map(x => x[0]);
  categoryChart.data.datasets[0].data = sorted.map(x => x[1]);
  categoryChart.update('none');
}

async function fetchTimeline() {
  const r = await fetch('/api/timeline');
  const d = await r.json();
  timelineChart.data.labels = d.labels;
  timelineChart.data.datasets[0].data = d.counts;
  timelineChart.update('none');
}

async function fetchAlerts() {
  const r = await fetch('/api/alerts');
  const alerts = await r.json();
  document.getElementById('alert-count').textContent = alerts.length + ' alerts';
  const tbody = document.getElementById('alert-table');
  tbody.innerHTML = alerts.slice().reverse().slice(0,50).map(a => {
    const ts = new Date(a.timestamp).toLocaleTimeString();
    const sevClass = `sev sev-${a.severity}`;
    return `<tr>
      <td>${ts}</td>
      <td><span class="${sevClass}">${a.severity}</span></td>
      <td style="color:var(--muted)">${a.rule_id}</td>
      <td>${a.name}</td>
      <td style="color:var(--muted)">${a.category}</td>
      <td style="color:#f87171">${a.src_ip}</td>
      <td>${a.dst_ip}:${a.dst_port}</td>
      <td style="color:var(--accent)">${a.protocol}</td>
    </tr>`;
  }).join('');
}

async function refresh() {
  await Promise.all([fetchStats(), fetchTimeline(), fetchAlerts()]);
}

refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(HTML)


if __name__ == "__main__":
    print("\n🛡  NIDS Dashboard starting at http://localhost:5000\n")
    app.run(debug=False, port=5000, use_reloader=False)
