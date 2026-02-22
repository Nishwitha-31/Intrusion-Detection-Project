# app_simple.py - COMPLETE WORKING VERSION
# COPY ALL THIS and save as app_simple.py

from flask import Flask, jsonify, request
import random
import time
import os
from datetime import datetime, timedelta

app = Flask(__name__)

# Global variables
is_running = True
packets_analyzed = 0
threats_detected = 0
start_time = datetime.now()

# ==================== DASHBOARD HTML ====================
DASHBOARD_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Smart IDS Dashboard</title>
    <style>
        body { font-family: Arial; background: #f5f5f5; padding: 20px; }
        .header { background: linear-gradient(90deg, #0066cc, #003366); 
                  color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px; }
        .cards { display: flex; gap: 15px; margin-bottom: 20px; }
        .card { flex: 1; background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        .card h3 { margin-top: 0; color: #333; }
        .card .value { font-size: 32px; font-weight: bold; margin: 10px 0; }
        .green { color: #28a745; }
        .blue { color: #007bff; }
        .orange { color: #fd7e14; }
        .red { color: #dc3545; }
        .buttons { display: flex; gap: 10px; margin: 20px 0; }
        .btn { padding: 12px 24px; border: none; border-radius: 5px; color: white; cursor: pointer; }
        .btn-primary { background: #007bff; }
        .btn-success { background: #28a745; }
        .btn-warning { background: #ffc107; }
        .btn-danger { background: #dc3545; }
        .api-links { background: white; padding: 20px; border-radius: 10px; margin: 20px 0; }
        .api-link { display: block; padding: 10px; margin: 5px 0; background: #e9ecef; 
                   border-radius: 5px; text-decoration: none; color: #333; }
        .api-link:hover { background: #dee2e6; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Smart Intrusion Detection System</h1>
        <p>Complete IDS with API Endpoints</p>
    </div>
    
    <div class="cards">
        <div class="card">
            <h3>📊 Packets Analyzed</h3>
            <div class="value" id="packets">0</div>
            <p>Total packets processed</p>
        </div>
        <div class="card">
            <h3>🚨 Threats Detected</h3>
            <div class="value red" id="threats">0</div>
            <p>Security threats found</p>
        </div>
        <div class="card">
            <h3>⚡ CPU Usage</h3>
            <div class="value" id="cpu">0%</div>
            <p>System resource usage</p>
        </div>
        <div class="card">
            <h3>⏱️ Uptime</h3>
            <div class="value" id="uptime">00:00:00</div>
            <p>System running time</p>
        </div>
    </div>
    
    <div class="buttons">
        <button class="btn btn-primary" onclick="startDetection()">▶ Start</button>
        <button class="btn btn-danger" onclick="stopDetection()">⏹ Stop</button>
        <a href="/manual"><button class="btn btn-success">🔍 Manual Check</button></a>
        <a href="/upload"><button class="btn btn-warning">📁 Upload Logs</button></a>
    </div>
    
    <div class="api-links">
        <h3>🔗 API Endpoints (Click to test):</h3>
        <a href="/api/stats" class="api-link" target="_blank">📊 /api/stats - System Statistics</a>
        <a href="/api/recent_attacks" class="api-link" target="_blank">🚨 /api/recent_attacks - Recent Attacks</a>
        <a href="/api/traffic" class="api-link" target="_blank">📈 /api/traffic - Traffic Data</a>
        <a href="/api/report" class="api-link" target="_blank">📄 /api/report - Generate Report</a>
        <a href="/api/health" class="api-link" target="_blank">❤️ /api/health - System Health</a>
        
        <button onclick="testAllAPIs()" style="margin-top: 15px; padding: 10px; background: #28a745; color: white; border: none; border-radius: 5px;">
            Test All APIs
        </button>
        <div id="apiResults" style="margin-top: 10px;"></div>
    </div>
    
    <div style="background: white; padding: 20px; border-radius: 10px; margin-top: 20px;">
        <h3>📡 Live Traffic (Simulated)</h3>
        <div id="traffic"></div>
    </div>
    
    <script>
        function startDetection() {
            fetch('/api/start', {method: 'POST'});
            alert('Detection started!');
        }
        
        function stopDetection() {
            fetch('/api/stop', {method: 'POST'});
            alert('Detection stopped!');
        }
        
        function testAllAPIs() {
            const apis = [
                {name: 'Stats', url: '/api/stats'},
                {name: 'Recent Attacks', url: '/api/recent_attacks'},
                {name: 'Traffic Data', url: '/api/traffic'},
                {name: 'Report', url: '/api/report'},
                {name: 'Health', url: '/api/health'}
            ];
            
            const resultsDiv = document.getElementById('apiResults');
            resultsDiv.innerHTML = '<h4>API Test Results:</h4>';
            
            apis.forEach(api => {
                fetch(api.url)
                .then(response => response.json())
                .then(data => {
                    resultsDiv.innerHTML += `<div style="color: green; margin: 5px 0;">
                        ✅ ${api.name}: SUCCESS (${data.message || 'Working'})
                    </div>`;
                })
                .catch(error => {
                    resultsDiv.innerHTML += `<div style="color: red; margin: 5px 0;">
                        ❌ ${api.name}: FAILED - ${error.message}
                    </div>`;
                });
            });
        }
        
        function updateDashboard() {
            fetch('/api/stats')
            .then(response => response.json())
            .then(data => {
                document.getElementById('packets').textContent = data.packets_analyzed;
                document.getElementById('threats').textContent = data.threats_detected;
                document.getElementById('cpu').textContent = data.cpu_usage + '%';
                document.getElementById('uptime').textContent = data.uptime;
                
                // Update traffic display
                let trafficHTML = '<table style="width:100%;"><tr><th>Time</th><th>Type</th><th>Source</th><th>Status</th></tr>';
                for(let i = 0; i < 5; i++) {
                    trafficHTML += `<tr>
                        <td>${new Date().toLocaleTimeString().slice(0,8)}</td>
                        <td>${['HTTP', 'HTTPS', 'SSH', 'DNS'][i%4]}</td>
                        <td>192.168.1.${100+i}</td>
                        <td style="color:${i%5==0?'red':'green'}">${i%5==0?'ATTACK':'NORMAL'}</td>
                    </tr>`;
                }
                trafficHTML += '</table>';
                document.getElementById('traffic').innerHTML = trafficHTML;
            });
            
            setTimeout(updateDashboard, 3000);
        }
        
        updateDashboard();
    </script>
</body>
</html>
'''

# ==================== MANUAL CHECK PAGE ====================
MANUAL_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Manual Detection</title>
    <style>
        body { font-family: Arial; padding: 40px; background: #f5f5f5; }
        .container { max-width: 500px; margin: auto; background: white; padding: 30px; border-radius: 10px; }
        input, select { width: 100%; padding: 10px; margin: 10px 0; }
        button { width: 100%; padding: 12px; background: #007bff; color: white; border: none; border-radius: 5px; }
        .result { margin-top: 20px; padding: 15px; border-radius: 5px; }
        .safe { background: #d4edda; color: #155724; }
        .attack { background: #f8d7da; color: #721c24; }
    </style>
</head>
<body>
    <div class="container">
        <h2>🔍 Manual Intrusion Check</h2>
        <form onsubmit="checkPacket(event)">
            Packet Size: <input type="number" name="size" value="500" required><br>
            Destination Port: 
            <select name="port">
                <option value="80">80 (HTTP)</option>
                <option value="443">443 (HTTPS)</option>
                <option value="22">22 (SSH)</option>
                <option value="3306">3306 (MySQL)</option>
            </select><br>
            Failed Logins: <input type="number" name="failed_logins" value="0" required><br>
            <button type="submit">Check for Threats</button>
        </form>
        <div id="result" class="result"></div>
        <a href="/" style="display:block; text-align:center; margin-top:20px;">← Back to Dashboard</a>
    </div>
    
    <script>
        function checkPacket(e) {
            e.preventDefault();
            const formData = new FormData(e.target);
            
            fetch('/api/check', {
                method: 'POST',
                body: new URLSearchParams(formData)
            })
            .then(r => r.json())
            .then(data => {
                const result = document.getElementById('result');
                result.className = 'result ' + (data.is_attack ? 'attack' : 'safe');
                result.innerHTML = data.is_attack ? 
                    '<h3>🚨 ATTACK DETECTED!</h3><p>' + data.reason + '</p>' :
                    '<h3>✅ NORMAL TRAFFIC</h3><p>All parameters are safe.</p>';
            });
        }
    </script>
</body>
</html>
'''

# ==================== UPLOAD PAGE ====================
UPLOAD_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <title>Upload Logs</title>
    <style>
        body { font-family: Arial; padding: 40px; background: #f5f5f5; }
        .container { max-width: 500px; margin: auto; background: white; padding: 30px; border-radius: 10px; }
        .upload-box { border: 2px dashed #007bff; padding: 40px; text-align: center; margin: 20px 0; }
        button { width: 100%; padding: 12px; background: #28a745; color: white; border: none; border-radius: 5px; }
    </style>
</head>
<body>
    <div class="container">
        <h2>📁 Upload Log Files</h2>
        <p>Upload network logs for analysis</p>
        <div class="upload-box">
            <input type="file" id="fileInput">
        </div>
        <button onclick="uploadFile()">Upload & Analyze</button>
        <div id="result" style="margin-top:20px;"></div>
        <a href="/" style="display:block; text-align:center; margin-top:20px;">← Back to Dashboard</a>
    </div>
    
    <script>
        function uploadFile() {
            const fileInput = document.getElementById('fileInput');
            if(!fileInput.files[0]) {
                alert('Please select a file first');
                return;
            }
            
            const formData = new FormData();
            formData.append('file', fileInput.files[0]);
            
            fetch('/api/upload', {
                method: 'POST',
                body: formData
            })
            .then(r => r.json())
            .then(data => {
                document.getElementById('result').innerHTML = 
                    `<div style="background:#d4edda; padding:15px; border-radius:5px;">
                        <h3>✅ Analysis Complete</h3>
                        <p>File: ${data.filename}</p>
                        <p>Threats found: ${data.threats_found}</p>
                    </div>`;
            });
        }
    </script>
</body>
</html>
'''

# ==================== API ROUTES ====================
@app.route('/')
def dashboard():
    return DASHBOARD_HTML

@app.route('/manual')
def manual_page():
    return MANUAL_HTML

@app.route('/upload')
def upload_page():
    return UPLOAD_HTML

@app.route('/api/stats')
def api_stats():
    global packets_analyzed, threats_detected, start_time
    packets_analyzed += random.randint(1, 5)
    if random.random() < 0.1:
        threats_detected += 1
    
    uptime = str(datetime.now() - start_time).split('.')[0]
    
    return jsonify({
        'status': 'success',
        'message': 'System statistics',
        'packets_analyzed': packets_analyzed,
        'threats_detected': threats_detected,
        'cpu_usage': round(random.uniform(5, 40), 1),
        'memory_usage': round(random.uniform(30, 70), 1),
        'uptime': uptime,
        'detection_running': is_running,
        'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })

@app.route('/api/recent_attacks')
def api_recent_attacks():
    attacks = []
    for i in range(5):
        attacks.append({
            'id': i + 1,
            'time': (datetime.now() - timedelta(minutes=i*10)).strftime("%H:%M"),
            'type': random.choice(['DDoS', 'Brute Force', 'Port Scan', 'SQL Injection']),
            'source': f"192.168.1.{random.randint(1, 255)}",
            'severity': random.choice(['Low', 'Medium', 'High']),
            'description': random.choice([
                'Multiple failed login attempts',
                'Large packet flood detected',
                'Suspicious port scanning',
                'Malicious payload detected'
            ])
        })
    
    return jsonify({
        'status': 'success',
        'message': 'Recent attacks list',
        'count': len(attacks),
        'attacks': attacks
    })

@app.route('/api/traffic')
def api_traffic():
    # Generate traffic data for charts
    times = []
    for i in range(10, 0, -1):
        times.append((datetime.now() - timedelta(minutes=i*2)).strftime("%H:%M"))
    
    return jsonify({
        'status': 'success',
        'message': 'Traffic data for charts',
        'times': times,
        'packets': [random.randint(10, 30) for _ in range(10)],
        'attacks': [random.randint(0, 5) for _ in range(10)],
        'throughput': random.randint(100, 1000)
    })

@app.route('/api/report')
def api_report():
    report = {
        'generated_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'period': 'Last 24 hours',
        'total_packets': packets_analyzed,
        'total_attacks': threats_detected,
        'attack_rate': f"{(threats_detected/max(1, packets_analyzed)*100):.2f}%",
        'top_threats': [
            {'type': 'DDoS', 'count': random.randint(5, 20)},
            {'type': 'Brute Force', 'count': random.randint(3, 10)},
            {'type': 'Port Scan', 'count': random.randint(2, 8)}
        ],
        'system_health': 'Good',
        'recommendations': [
            'Monitor network traffic regularly',
            'Update firewall rules',
            'Review security logs weekly'
        ]
    }
    
    return jsonify({
        'status': 'success',
        'message': 'Report generated successfully',
        'report': report,
        'download_link': '/api/download/report.pdf'
    })

@app.route('/api/health')
def api_health():
    return jsonify({
        'status': 'healthy',
        'message': 'System is running normally',
        'timestamp': datetime.now().isoformat(),
        'version': '1.0.0',
        'components': {
            'database': 'connected',
            'detection_engine': 'running',
            'api': 'operational',
            'ui': 'serving'
        }
    })

@app.route('/api/start', methods=['POST'])
def api_start():
    global is_running
    is_running = True
    return jsonify({
        'status': 'success',
        'message': 'Detection started'
    })

@app.route('/api/stop', methods=['POST'])
def api_stop():
    global is_running
    is_running = False
    return jsonify({
        'status': 'success',
        'message': 'Detection stopped'
    })

@app.route('/api/check', methods=['POST'])
def api_check():
    size = int(request.form.get('size', 500))
    port = int(request.form.get('port', 80))
    failed_logins = int(request.form.get('failed_logins', 0))
    
    is_attack = False
    reason = ""
    
    if size > 1300:
        is_attack = True
        reason = f"Large packet size ({size} bytes) - Possible DDoS"
    elif port in [22, 23] and failed_logins > 0:
        is_attack = True
        reason = f"Suspicious port {port} with {failed_logins} failed logins - Possible Brute Force"
    elif failed_logins >= 3:
        is_attack = True
        reason = f"{failed_logins} failed login attempts - Possible Brute Force"
    
    return jsonify({
        'is_attack': is_attack,
        'reason': reason if is_attack else "All parameters normal",
        'confidence': random.randint(80, 99) if is_attack else random.randint(95, 99),
        'timestamp': datetime.now().strftime("%H:%M:%S")
    })

@app.route('/api/upload', methods=['POST'])
def api_upload():
    if 'file' not in request.files:
        return jsonify({'error': 'No file'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Simulate analysis
    threats_found = random.randint(0, 10)
    
    return jsonify({
        'status': 'success',
        'message': 'File analyzed successfully',
        'filename': file.filename,
        'size': len(file.read()),
        'threats_found': threats_found,
        'analysis_time': f"{random.uniform(0.5, 2.0):.2f}s",
        'recommendation': 'Review findings in dashboard' if threats_found > 0 else 'No action needed'
    })

@app.route('/api/download/<filename>')
def api_download(filename):
    return jsonify({
        'status': 'success',
        'message': f'Download {filename}',
        'note': 'This is a simulated download endpoint'
    })

# ==================== START SERVER ====================
if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 SMART INTRUSION DETECTION SYSTEM")
    print("="*60)
    print("📊 Dashboard:      http://127.0.0.1:5000")
    print("🔍 Manual Check:   http://127.0.0.1:5000/manual")
    print("📁 Upload Logs:    http://127.0.0.1:5000/upload")
    print("\n🔗 API Endpoints:")
    print("  📊 /api/stats          - System statistics")
    print("  🚨 /api/recent_attacks - Recent attacks")
    print("  📈 /api/traffic        - Traffic data")
    print("  📄 /api/report         - Generate report")
    print("  ❤️ /api/health         - System health")
    print("  ▶️ /api/start          - Start detection (POST)")
    print("  ⏹️ /api/stop           - Stop detection (POST)")
    print("  🔍 /api/check          - Manual check (POST)")
    print("  📁 /api/upload         - Upload logs (POST)")
    print("="*60 + "\n")
    
    app.run(debug=True, port=5000)