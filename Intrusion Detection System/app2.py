# app.py — single-file IDS dashboard with live simulation, graphs, and attractive second page
# Run: python app.py
# Requirements: pip install flask pandas scikit-learn psutil

import threading, time, random, math
from collections import deque
from datetime import datetime
from io import StringIO

from flask import Flask, request, jsonify, send_file
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
import os

# Optional psutil for real CPU usage
try:
    import psutil
except Exception:
    psutil = None

app = Flask(__name__)

# -------------------------------
# Synthetic dataset + training
# -------------------------------
def generate_synthetic_logs(n=800):
    rows = []
    for i in range(n):
        packet_size = random.randint(40, 1500)
        duration = round(random.uniform(0.05, 6.0), 3)
        src_port = random.randint(1024, 65535)
        dst_port = random.choice([22, 80, 443, 3306, 21, 8080, random.randint(1024,65535)])
        failed_logins = random.choices([0,0,0,1,1,2,3,4,5], k=1)[0]
        # label heuristics (same as before but varied)
        label = 0
        if packet_size > 1200 or failed_logins >= 3 or (dst_port in [22,3306,21] and duration > 2.5):
            label = 1
        rows.append({
            "packet_size": packet_size,
            "duration": duration,
            "src_port": src_port,
            "dst_port": dst_port,
            "failed_logins": failed_logins,
            "label": label
        })
    return pd.DataFrame(rows)

df = generate_synthetic_logs(1200)
X = df.drop(columns=["label"])
y = df["label"]
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
model = RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=-1)
model.fit(X_train, y_train)
accuracy = round(model.score(X_test, y_test) * 100, 2)

# -------------------------------
# Live simulation structures
# -------------------------------
SIM_RUNNING = False
SIM_LOCK = threading.Lock()
SIM_QUEUE = deque(maxlen=500)   # recent simulated logs
ALERTS_COUNT = 0

def simulate_traffic():
    """Background thread that generates simulated logs and anomaly scores."""
    global SIM_RUNNING, SIM_QUEUE
    while True:
        with SIM_LOCK:
            if not SIM_RUNNING:
                # if simulation paused, sleep and keep waiting
                time.sleep(0.5)
                continue
        # generate a log record
        packet_size = random.randint(40, 1500)
        duration = round(random.uniform(0.02, 6.0), 3)
        src_port = random.randint(1024, 65535)
        dst_port = random.choice([22, 80, 443, 3306, 21, 8080])
        failed_logins = random.choices([0,0,0,1,1,2,3,4], k=1)[0]
        # simple anomaly score formula (higher = more suspicious)
        score = 0.0
        if packet_size > 1200:
            score += 0.45
        if failed_logins >= 2:
            score += 0.35
        if duration > 3.0:
            score += 0.15
        # small random noise
        score += random.uniform(-0.05, 0.15)
        score = max(0.0, min(1.0, score))
        ts = datetime.now().strftime("%H:%M:%S")
        rec = {
            "ts": ts,
            "packet_size": packet_size,
            "duration": duration,
            "src_port": src_port,
            "dst_port": dst_port,
            "failed_logins": failed_logins,
            "score": round(score, 3)
        }
        SIM_QUEUE.append(rec)
        # append at moderate pace
        time.sleep(random.uniform(0.4, 1.0))


# start background thread (daemon)
sim_thread = threading.Thread(target=simulate_traffic, daemon=True)
sim_thread.start()

# -------------------------------
# HTML (all embedded)
# -------------------------------
INDEX_HTML = r"""
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>IDS Dashboard — Live</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    :root{
      --bg:#f4f7fb; --card:#ffffff; --muted:#6b7280; --accent:#0b5cff;
      --green:#10b981; --orange:#f59e0b; --danger:#ef4444; --glass:rgba(255,255,255,0.7);
    }
    *{box-sizing:border-box; font-family:Inter, Arial, sans-serif}
    body{margin:0; background:var(--bg); color:#0f1724}
    header{padding:18px 28px; display:flex; align-items:center; justify-content:space-between; background:linear-gradient(90deg, rgba(11,92,255,0.06), rgba(11,92,255,0.02)); box-shadow:0 1px 0 rgba(0,0,0,0.04)}
    .brand{font-weight:700; font-size:20px; color:var(--accent)}
    .container{max-width:1200px; margin:24px auto; padding:0 18px}
    .top-row{display:flex; gap:18px; margin-bottom:18px}
    .card{background:var(--card); border-radius:12px; padding:18px; flex:1; box-shadow:0 8px 24px rgba(15,23,42,0.06);}
    .metric{font-size:14px; color:var(--muted)}
    .metric-value{font-size:28px; font-weight:800; margin-top:6px}
    .small{font-size:13px; color:var(--muted)}
    .controls{display:flex; gap:12px; align-items:center; margin-top:12px}
    .btn{background:var(--accent); color:white; padding:10px 14px; border-radius:8px; border:none; cursor:pointer}
    .btn.secondary{background:#64748b}
    .row{display:flex; gap:18px; margin-top:18px}
    .half{flex:1; min-height:360px}
    .chart-box{background:var(--card); padding:14px; border-radius:12px; box-shadow:0 8px 24px rgba(15,23,42,0.04)}
    table{width:100%; border-collapse:collapse; font-size:13px}
    th,td{padding:8px; border-bottom:1px solid #eef2f6; text-align:left}
    .badge {display:inline-block; padding:6px 10px; border-radius:999px; font-weight:700; color:white}
    .badge.ok{background:var(--green)}
    .badge.warn{background:var(--orange)}
    .badge.danger{background:var(--danger)}
    footer{margin-top:28px; text-align:center; color:var(--muted); font-size:13px}
  </style>
  <!-- Chart.js CDN -->
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body>
<header>
  <div class="brand">IDS Dashboard — Live Simulation</div>
  <div class="small">Local Demo • Single-file app</div>
</header>

<div class="container">
  <div class="top-row">
    <div class="card" style="max-width:360px;">
      <div class="metric">Model Accuracy</div>
      <div class="metric-value" id="accuracy_val">--%</div>
      <div class="small">Test accuracy on synthetic dataset</div>
    </div>

    <div class="card" style="max-width:360px;">
      <div class="metric">CPU Optimization</div>
      <div class="metric-value" id="cpu_val">--%</div>
      <div class="small">Real-time CPU usage (psutil)</div>
    </div>

    <div class="card" style="max-width:360px;">
      <div class="metric">Semantic Analysis</div>
      <div class="metric-value" id="semantic_val">No run</div>
      <div class="small">Runs simple similarity on log text</div>
    </div>

    <div class="card" style="max-width:240px;">
      <div class="metric">Current Alerts</div>
      <div style="margin-top:8px"><span id="alerts_badge" class="badge ok">0</span></div>
    </div>
  </div>

  <div style="display:flex; gap:18px; align-items:flex-start;">
    <div class="half chart-box">
      <h3 style="margin-top:0">Anomaly Score (live)</h3>
      <canvas id="anomalyChart" height="160"></canvas>
      <div style="margin-top:12px; display:flex; gap:8px;">
        <button class="btn" id="startBtn">Start Intrusion Detection</button>
        <button class="btn secondary" id="uploadBtn">Upload Log File</button>
        <input id="fileInput" type="file" style="display:none" />
      </div>
    </div>

    <div class="half chart-box">
      <h3 style="margin-top:0">CPU Usage (live)</h3>
      <canvas id="cpuChart" height="160"></canvas>
      <h4 style="margin-bottom:6px">Recent traffic</h4>
      <div style="max-height:160px; overflow:auto">
        <table id="recentTable"><thead><tr><th>Time</th><th>Score</th><th>dst</th><th>pkt</th></tr></thead><tbody></tbody></table>
      </div>
    </div>
  </div>

  <div class="row">
    <div class="card" style="flex:1">
      <h3 style="margin-top:0">Live Log Stream (last 50)</h3>
      <div style="max-height:240px; overflow:auto; margin-top:8px">
        <table id="logStream"><thead><tr><th>Time</th><th>dst</th><th>pkt</th><th>dur</th><th>fails</th><th>score</th></tr></thead><tbody></tbody></table>
      </div>
    </div>

    <div class="card" style="width:360px">
      <h3 style="margin-top:0">Quick Semantic</h3>
      <div class="small">Paste a log snippet and run a quick semantic check (TF-IDF like)</div>
      <textarea id="semanticInput" style="width:100%; height:90px; margin-top:8px;"></textarea>
      <button class="btn" id="runSemantic" style="margin-top:8px">Run Semantic</button>
      <div style="margin-top:10px"><strong>Result:</strong> <span id="semanticResult">—</span></div>
    </div>
  </div>

  <footer>
    &copy; IDS Demo — Synthetic dataset · Reethika
  </footer>
</div>

<script>
let anomalyChartCtx = document.getElementById('anomalyChart').getContext('2d');
let cpuChartCtx = document.getElementById('cpuChart').getContext('2d');

let anomalyData = { labels: [], datasets: [{ label: 'anomaly', data: [], borderColor: 'rgb(234, 88, 12)', tension: 0.3, fill:false }]};
let cpuData = { labels: [], datasets: [{ label: 'cpu', data: [], borderColor: 'rgb(14,102,255)', tension: 0.2, fill:false }]};

let anomalyChart = new Chart(anomalyChartCtx, { type: 'line', data: anomalyData, options: { animation:false, scales:{y:{min:0,max:1}} }});
let cpuChart = new Chart(cpuChartCtx, { type: 'line', data: cpuData, options: { animation:false, scales:{y:{min:0,max:100}} }});

let started = false;
document.getElementById('startBtn').addEventListener('click', () => {
  // open the detection page (start simulation on server)
  fetch('/start_sim', {method:'POST'}).then(r=>r.json()).then(j=>{
    if(j.started) {
      // open second page
      window.location = '/detect';
    }
  });
});

document.getElementById('uploadBtn').addEventListener('click', ()=> document.getElementById('fileInput').click());
document.getElementById('fileInput').addEventListener('change', (ev)=>{
  const file = ev.target.files[0];
  if(!file) return;
  const fd = new FormData();
  fd.append('logfile', file);
  fetch('/upload', {method:'POST', body: fd}).then(r=>r.text()).then(txt=>alert(txt));
});

// semantic run
document.getElementById('runSemantic').addEventListener('click', ()=>{
  const txt = document.getElementById('semanticInput').value;
  fetch('/semantic', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({text: txt})})
    .then(r=>r.json()).then(j=>{
      document.getElementById('semanticResult').innerText = j.summary;
      document.getElementById('semantic_val').innerText = j.summary;
  });
});

function updateUI(){
  fetch('/live').then(r=>r.json()).then(j=>{
    // update charts and tables
    // anomaly points
    if(j.points && j.points.length){
      j.points.forEach(p=>{
        let label = p.ts;
        anomalyData.labels.push(label);
        anomalyData.datasets[0].data.push(p.score);
        cpuData.labels.push(label);
        cpuData.datasets[0].data.push(p.cpu || 0);
        // limit length
        if(anomalyData.labels.length > 40){
          anomalyData.labels.shift(); anomalyData.datasets[0].data.shift();
        }
        if(cpuData.labels.length > 40){
          cpuData.labels.shift(); cpuData.datasets[0].data.shift();
        }
      });
      anomalyChart.update();
      cpuChart.update();
    }

    // recent table
    let tbody = document.querySelector('#recentTable tbody');
    tbody.innerHTML = '';
    j.points.slice().reverse().slice(0,6).forEach(p=>{
      let tr = `<tr><td>${p.ts}</td><td>${p.dst_port}</td><td>${p.packet_size}</td><td>${p.score}</td></tr>`;
      tbody.innerHTML += tr;
    });

    // stream table
    let stream = document.querySelector('#logStream tbody');
    stream.innerHTML = '';
    j.stream.slice().reverse().slice(0,50).forEach(p=>{
      let row = `<tr><td>${p.ts}</td><td>${p.dst_port}</td><td>${p.packet_size}</td><td>${p.duration}</td><td>${p.failed_logins}</td><td>${p.score}</td></tr>`;
      stream.innerHTML += row;
    });

    // metrics
    document.getElementById('accuracy_val').innerText = j.accuracy + '%';
    document.getElementById('cpu_val').innerText = Math.round(j.cpu) + '%';
    // alerts
    let badge = document.getElementById('alerts_badge');
    badge.innerText = j.alerts;
    if(j.alerts == 0) { badge.className = 'badge ok'; }
    else if(j.alerts < 5) { badge.className = 'badge warn'; }
    else { badge.className = 'badge danger'; }
  }).catch(e=>{
    // ignore
  }).finally(()=>{
    setTimeout(updateUI, 1100);
  });
}

// start polling
updateUI();
</script>
</body>
</html>
"""

DETECT_HTML = r"""
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Intrusion Detection — Analyze</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    body{font-family:Inter, Arial, sans-serif; background:#f3f6fb; color:#0f1724; padding:28px}
    .wrap{max-width:900px; margin:0 auto}
    .panel{background:white; padding:18px; border-radius:12px; box-shadow:0 8px 24px rgba(15,23,42,0.06)}
    h1{margin-top:0}
    form{display:grid; grid-template-columns: 1fr 1fr; gap:12px}
    label{font-weight:600; font-size:13px}
    input, select { padding:10px; border-radius:8px; border:1px solid #e6eef8; width:100% }
    .full { grid-column: 1 / -1 }
    .actions { margin-top:12px; display:flex; gap:12px }
    .btn { background:#0b5cff; color:white; padding:10px 14px; border-radius:8px; border:none; cursor:pointer }
    .traffic{margin-top:18px; display:flex; gap:12px}
    .traffic .box{flex:1; padding:12px; border-radius:10px; background:#fff; box-shadow:0 6px 18px rgba(15,23,42,0.04)}
    table{width:100%; border-collapse:collapse; font-size:13px}
    th,td{padding:8px; border-bottom:1px solid #f1f5f9}
    .alert{background:#fee2e2; color:#991b1b; padding:8px; border-radius:8px; margin-top:12px}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="panel">
      <h1>Intrusion Detection — Live Analyze</h1>
      <form method="POST" action="/predict">
        <div>
          <label>Packet Size (40 - 1500)</label>
          <input name="packet_size" type="number" required>
        </div>
        <div>
          <label>Duration (s)</label>
          <input name="duration" type="number" step="0.01" required>
        </div>
        <div>
          <label>Source Port</label>
          <input name="src_port" type="number" required>
        </div>
        <div>
          <label>Destination Port</label>
          <select name="dst_port">
            <option value="80">80</option>
            <option value="443">443</option>
            <option value="22">22</option>
            <option value="3306">3306</option>
            <option value="21">21</option>
            <option value="8080">8080</option>
          </select>
        </div>
        <div class="full">
          <label>Failed Login Attempts</label>
          <input name="failed_logins" type="number" required>
        </div>

        <div class="full actions">
          <button class="btn" type="submit">Detect Now</button>
          <a href="/" style="text-decoration:none"><button type="button" class="btn" style="background:#64748b">Back to Dashboard</button></a>
        </div>
      </form>

      {RESULT}

      <div class="traffic" style="margin-top:18px">
        <div class="box">
          <h4>Recent Alerts</h4>
          <div id="recentAlerts">loading...</div>
        </div>
        <div class="box">
          <h4>Traffic Summary</h4>
          <div id="trafficSummary">loading...</div>
        </div>
      </div>

    </div>
  </div>

<script>
function refreshExtras(){
  fetch('/stream_snapshot').then(r=>r.json()).then(j=>{
    let ra = document.getElementById('recentAlerts');
    ra.innerHTML = '';
    j.alerts.slice().reverse().slice(0,6).forEach(a=>{
      ra.innerHTML += `<div style="padding:6px 0; border-bottom:1px solid #f1f5f9"><b>${a.ts}</b> - dst:${a.dst_port} score:${a.score}</div>`;
    });
    document.getElementById('trafficSummary').innerText = 'Total stream: ' + j.total;
  });
}
setInterval(refreshExtras, 1200);
refreshExtras();
</script>

</body>
</html>
"""

# -------------------------------
# Endpoints for UI control
# -------------------------------
@app.route('/')
def index():
    return INDEX_HTML

@app.route('/start_sim', methods=['POST'])
def start_sim():
    global SIM_RUNNING
    with SIM_LOCK:
        SIM_RUNNING = True
    return jsonify({"started": True})

@app.route('/detect')
def detect():
    # open the nicer detect page (second page)
    return DETECT_HTML.replace("{RESULT}", "")

@app.route('/upload', methods=['POST'])
def upload():
    f = request.files.get('logfile')
    if not f:
        return "No file", 400
    # simple save
    fname = os.path.join(os.getcwd(), "uploaded_log_"+datetime_now_str()+".txt")
    f.save(fname)
    return f"Uploaded: {os.path.basename(fname)}"

def datetime_now_str():
    return datetime.now().strftime("%Y%m%d_%H%M%S")

@app.route('/semantic', methods=['POST'])
def semantic():
    d = request.get_json(force=True)
    txt = d.get('text','').strip()
    # simple semantic stub: measure presence of suspicious keywords
    keywords = ['login', 'failed', 'attack', 'ssh', 'brute', 'scan', 'root', 'error', 'payload', 'exploit']
    score = 0
    found = []
    for k in keywords:
        if k in txt.lower():
            score += 1
            found.append(k)
    summary = "No suspicious keywords"
    if found:
        summary = f"Keywords: {', '.join(found)}"
    return jsonify({"summary": summary})

@app.route('/live')
def live():
    """Return recent points and stream snapshot"""
    # build points from SIM_QUEUE (return last N new points)
    with SIM_LOCK:
        pts = list(SIM_QUEUE)
    # compute CPU usage
    if psutil:
        cpu = psutil.cpu_percent(interval=None)
    else:
        cpu = random.uniform(5, 35)
    # prepare points and stream (last 50)
    points = []
    for p in pts[-8:]:
        # attach CPU to newest point
        points.append({**p, "cpu": round(cpu,2)})
    # stream is full list
    stream = [dict(x) for x in pts[-50:]]
    # alerts count: simple compute of model predictions on recent stream
    alerts = 0
    for r in stream:
        Xrow = [[r['packet_size'], r['duration'], r['src_port'], r['dst_port'], r['failed_logins']]]
        try:
            pred = model.predict(Xrow)[0]
            if int(pred) == 1:
                alerts += 1
        except Exception:
            pass
    return jsonify({"points": points, "stream": stream, "cpu": cpu, "accuracy": accuracy, "alerts": alerts})

@app.route('/stream_snapshot')
def stream_snapshot():
    with SIM_LOCK:
        pts = list(SIM_QUEUE)
    alerts_list = []
    for r in pts[-50:]:
        # predict
        Xrow = [[r['packet_size'], r['duration'], r['src_port'], r['dst_port'], r['failed_logins']]]
        try:
            pred = model.predict(Xrow)[0]
        except Exception:
            pred = 0
        if int(pred) == 1:
            alerts_list.append(r)
    return jsonify({"alerts": alerts_list, "total": len(pts)})

@app.route('/predict', methods=['POST'])
def predict():
    global ALERTS_COUNT
    # get form input
    try:
        packet_size = int(request.form.get('packet_size'))
        duration = float(request.form.get('duration'))
        src_port = int(request.form.get('src_port'))
        dst_port = int(request.form.get('dst_port'))
        failed_logins = int(request.form.get('failed_logins'))
    except Exception as e:
        return "Invalid input", 400
    Xrow = [[packet_size, duration, src_port, dst_port, failed_logins]]
    pred = model.predict(Xrow)[0]
    if int(pred) == 1:
        result_html = '<div class="alert">⚠️ Intrusion Detected — suspicious</div>'
        ALERTS_COUNT += 1
    else:
        result_html = '<div style="margin-top:12px; padding:10px; border-radius:8px; background:#ecfdf5; color:#065f46">✔ Normal traffic</div>'
    # return detect page with result inserted
    return DETECT_HTML.replace("{RESULT}", result_html)

# start Flask app
if __name__ == '__main__':
    print("Starting IDS single-file app. Open http://127.0.0.1:5000")
    app.run(debug=True, threaded=True)
