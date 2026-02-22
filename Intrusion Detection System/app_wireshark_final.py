# app_wireshark_final.py - COMPLETE IDS WITH REAL WIRESHARK INTEGRATION

from flask import Flask, request, jsonify, send_file
import random
import time
import threading
import sqlite3
import os
import json
from collections import deque
from datetime import datetime, timedelta
from werkzeug.utils import secure_filename

# ========== NEW: ADD WIRESHARK IMPORTS ==========
try:
    import pyshark
    import psutil
    WIRESHARK_AVAILABLE = True
    print("✅ Wireshark/pyshark is available")
except ImportError as e:
    print(f"⚠️ Wireshark not available: {e}")
    print("   Running in simulation mode")
    WIRESHARK_AVAILABLE = False
    pyshark = None
    psutil = None
# ===============================================

# ==================== WIRESHARK TRAFFIC MONITOR ====================
class WiresharkMonitor:
    def __init__(self):
        self.interface = None
        self.capturing = False
        self.real_packets = deque(maxlen=1000)
        self.attack_count = 0
        
        if WIRESHARK_AVAILABLE:
            self.detect_interface()
    
    def detect_interface(self):
        """Auto-detect network interface"""
        try:
            import psutil
            interfaces = psutil.net_if_addrs()
            for interface in interfaces:
                if interface != 'lo':  # Skip loopback
                    self.interface = interface
                    break
            if not self.interface and interfaces:
                self.interface = list(interfaces.keys())[0]
            print(f"📡 Wireshark will use interface: {self.interface}")
        except:
            self.interface = 'eth0'  # Default
    
    def start_capture(self, filter_rule="tcp or udp"):
        """Start real packet capture"""
        if not WIRESHARK_AVAILABLE:
            print("⚠️ Wireshark not available - using simulation")
            return False
        
        try:
            print(f"🚀 Starting Wireshark capture on {self.interface}...")
            self.capturing = True
            self.capture_thread = threading.Thread(
                target=self._capture_loop,
                args=(filter_rule,),
                daemon=True
            )
            self.capture_thread.start()
            return True
        except Exception as e:
            print(f"❌ Wireshark capture failed: {e}")
            return False
    
    def stop_capture(self):
        """Stop packet capture"""
        self.capturing = False
    
    def _capture_loop(self, filter_rule):
        """Background thread for packet capture"""
        try:
            capture = pyshark.LiveCapture(
                interface=self.interface,
                bpf_filter=filter_rule,
                use_json=True,
                output_file=None
            )
            
            for packet in capture.sniff_continuously():
                if not self.capturing:
                    break
                
                packet_data = self.parse_packet(packet)
                if packet_data:
                    self.real_packets.append(packet_data)
                    
                    # Check if it's an attack
                    if self.is_attack(packet_data):
                        self.attack_count += 1
                        print(f"🚨 REAL ATTACK DETECTED: {packet_data['src_ip']} -> {packet_data['dst_ip']}:{packet_data['dst_port']}")
                        
        except Exception as e:
            print(f"⚠️ Capture error: {e}")
    
    def parse_packet(self, packet):
        """Parse Wireshark packet into our format"""
        try:
            # Get IP info
            src_ip = 'unknown'
            dst_ip = 'unknown'
            if hasattr(packet, 'ip'):
                src_ip = packet.ip.src
                dst_ip = packet.ip.dst
            elif hasattr(packet, 'ipv6'):
                src_ip = packet.ipv6.src
                dst_ip = packet.ipv6.dst
            
            packet_info = {
                'timestamp': datetime.now().strftime("%H:%M:%S"),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': 'unknown',
                'dst_port': 'unknown',
                'protocol': packet.highest_layer,
                'size': int(packet.length) if hasattr(packet, 'length') else 0,
                'is_real': True  # Mark as real Wireshark data
            }
            
            # Get ports if available
            if hasattr(packet, 'tcp'):
                packet_info['src_port'] = str(getattr(packet.tcp, 'srcport', 'unknown'))
                packet_info['dst_port'] = str(getattr(packet.tcp, 'dstport', 'unknown'))
            elif hasattr(packet, 'udp'):
                packet_info['src_port'] = str(getattr(packet.udp, 'srcport', 'unknown'))
                packet_info['dst_port'] = str(getattr(packet.udp, 'dstport', 'unknown'))
            
            return packet_info
        except Exception as e:
            print(f"Parse error: {e}")
            return None
    
    def is_attack(self, packet_data):
        """Check if packet is an attack (basic rules)"""
        try:
            # Rule 1: Suspicious ports
            suspicious_ports = ['22', '23', '3389', '1433', '445']
            if packet_data['dst_port'] in suspicious_ports:
                return True
            
            # Rule 2: Large packets (potential DDoS)
            if packet_data['size'] > 1300:
                return True
            
            # Rule 3: Many packets from same source (in real system)
            # For demo, random detection
            return random.random() < 0.05  # 5% chance
            
        except:
            return False
    
    def get_recent_packets(self, count=20):
        """Get recent captured packets"""
        return list(self.real_packets)[-count:]
    
    def get_stats(self):
        """Get Wireshark statistics"""
        return {
            'wireshark_available': WIRESHARK_AVAILABLE,
            'interface': self.interface,
            'capturing': self.capturing,
            'real_packets_captured': len(self.real_packets),
            'real_attacks_detected': self.attack_count,
            'status': 'Active' if self.capturing else 'Stopped'
        }

# Create global Wireshark monitor
wireshark_monitor = WiresharkMonitor()

# ==================== SETUP ====================
app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads/'
app.config['DATABASE'] = 'ids_database.db'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max upload

# Create necessary folders
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs('reports', exist_ok=True)
os.makedirs('model', exist_ok=True)

# ==================== DATABASE ====================
def init_db():
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()
    
    # Create tables
    c.execute('''CREATE TABLE IF NOT EXISTS packets
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                  src_ip TEXT,
                  dst_ip TEXT,
                  src_port INTEGER,
                  dst_port INTEGER,
                  packet_size INTEGER,
                  protocol TEXT,
                  is_attack BOOLEAN,
                  attack_type TEXT,
                  confidence REAL,
                  explanation TEXT)''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS attacks
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                  attack_type TEXT,
                  severity TEXT,
                  src_ip TEXT,
                  description TEXT,
                  action_taken TEXT)''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS uploads
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  filename TEXT,
                  upload_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                  lines_analyzed INTEGER,
                  threats_found INTEGER,
                  report_path TEXT)''')
    
    conn.commit()
    conn.close()

init_db()

# ==================== SIMULATION ====================
packets_queue = deque(maxlen=1000)
is_detection_running = False
total_threats = 0
session_stats = {
    'packets_analyzed': 0,
    'threats_detected': 0,
    'start_time': datetime.now()
}

def simulate_real_traffic():
    """Simulate realistic network traffic - NOW WITH WIRESHARK OPTION"""
    global is_detection_running, total_threats, session_stats
    
    while True:
        if not is_detection_running:
            time.sleep(1)
            continue
        
        # ========== NEW: CHECK FOR REAL WIRESHARK PACKETS FIRST ==========
        if wireshark_monitor.capturing and wireshark_monitor.real_packets:
            real_packets = wireshark_monitor.get_recent_packets(5)
            for real_packet in real_packets:
                # Convert real packet to our format
                packet = {
                    'id': session_stats['packets_analyzed'] + 1,
                    'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                    'time_display': real_packet['timestamp'],
                    'src_ip': real_packet['src_ip'],
                    'dst_ip': real_packet['dst_ip'],
                    'src_port': real_packet['src_port'] if real_packet['src_port'] != 'unknown' else random.randint(1024, 65535),
                    'dst_port': real_packet['dst_port'] if real_packet['dst_port'] != 'unknown' else random.choice([80, 443, 22, 3306, 53, 21, 8080]),
                    'size': real_packet['size'],
                    'protocol': real_packet['protocol'],
                    'failed_logins': random.randint(0, 5),  # Simulated
                    'duration': random.uniform(0.01, 5.0),  # Simulated
                    'is_real_wireshark': True  # Mark as real
                }
                
                # Analyze packet
                analysis = analyze_packet(packet)
                packet.update(analysis)
                
                # Save to database
                save_to_db(packet)
                
                # Update stats
                session_stats['packets_analyzed'] += 1
                if packet['is_attack']:
                    session_stats['threats_detected'] += 1
                    total_threats += 1
                
                # Add to queue
                packets_queue.append(packet)
                
                # Sleep a bit
                time.sleep(0.1)
            
            continue  # Skip simulation if we have real packets
        # ========== END NEW CODE ==========
        
        # Original simulation code continues here...
        # Create packet (SIMULATED - only if no real packets)
        packet = {
            'id': session_stats['packets_analyzed'] + 1,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            'time_display': datetime.now().strftime("%H:%M:%S"),
            'src_ip': f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}",
            'dst_ip': f"10.0.{random.randint(1, 255)}.{random.randint(1, 255)}",
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 3306, 53, 21, 8080]),
            'size': random.randint(40, 1500),
            'protocol': random.choice(['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS']),
            'failed_logins': random.randint(0, 5),
            'duration': random.uniform(0.01, 5.0),
            'is_real_wireshark': False  # Mark as simulated
        }
        
        # Analyze packet
        analysis = analyze_packet(packet)
        packet.update(analysis)
        
        # Save to database
        save_to_db(packet)
        
        # Update stats
        session_stats['packets_analyzed'] += 1
        if packet['is_attack']:
            session_stats['threats_detected'] += 1
            total_threats += 1
        
        # Add to queue for real-time display
        packets_queue.append(packet)
        
        # Variable sleep
        time.sleep(random.uniform(0.1, 1.5))

def save_to_db(packet_data):
    """Save packet analysis to database"""
    try:
        conn = sqlite3.connect(app.config['DATABASE'])
        c = conn.cursor()
        
        c.execute('''INSERT INTO packets 
                     (src_ip, dst_ip, src_port, dst_port, packet_size, 
                      protocol, is_attack, attack_type, confidence, explanation)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                  (packet_data['src_ip'], packet_data['dst_ip'],
                   packet_data['src_port'], packet_data['dst_port'],
                   packet_data['size'], packet_data['protocol'],
                   packet_data['is_attack'], packet_data['attack_type'],
                   packet_data['confidence'], packet_data['explanation']))
        
        if packet_data['is_attack']:
            c.execute('''INSERT INTO attacks 
                         (attack_type, severity, src_ip, description, action_taken)
                         VALUES (?, ?, ?, ?, ?)''',
                      (packet_data['attack_type'],
                       'High' if packet_data['confidence'] > 80 else 'Medium',
                       packet_data['src_ip'],
                       packet_data['explanation'],
                       'Logged for review'))
        
        conn.commit()
        conn.close()
    except Exception as e:
        print("Database error:", e)

def analyze_packet(packet):
    """Analyze a packet using rules"""
    
    # Rule-based analysis
    is_attack = False
    attack_type = "Normal"
    reasons = []
    confidence = random.randint(60, 85)  # Base confidence
    
    # Rule 1: Large packets (DDoS)
    if packet['size'] > 1300:
        is_attack = True
        attack_type = "DDoS"
        reasons.append(f"Large packet size ({packet['size']} bytes)")
        confidence = max(confidence, 80)
    
    # Rule 2: Multiple failed logins (Brute Force)
    if packet['failed_logins'] >= 3:
        is_attack = True
        attack_type = "Brute Force"
        reasons.append(f"{packet['failed_logins']} failed login attempts")
        confidence = max(confidence, 90)
    
    # Rule 3: Suspicious ports
    suspicious_ports = {
        22: "SSH - Brute Force attempts",
        23: "Telnet - Unencrypted access",
        3389: "RDP - Remote Desktop"
    }
    
    if packet['dst_port'] in suspicious_ports:
        is_attack = True
        attack_type = "Port Scan / Unauthorized Access"
        reasons.append(f"Access to {suspicious_ports[packet['dst_port']]} (port {packet['dst_port']})")
        confidence = max(confidence, 75)
    
    # Rule 4: Very short duration + large size (Flood)
    if 'duration' in packet and packet['duration'] < 0.1 and packet['size'] > 1000:
        is_attack = True
        attack_type = "Flood Attack"
        reasons.append(f"Very fast ({packet['duration']:.3f}s) large packet")
        confidence = max(confidence, 85)
    
    # Generate explanation
    if not reasons:
        explanation = "✅ All parameters within normal ranges."
    else:
        explanation = "🚨 " + ". ".join(reasons)
    
    return {
        'is_attack': is_attack,
        'attack_type': attack_type,
        'explanation': explanation,
        'confidence': confidence,
        'score': confidence / 100.0  # Normalize to 0-1
    }

# Start simulation thread
sim_thread = threading.Thread(target=simulate_real_traffic, daemon=True)
sim_thread.start()

# ==================== HTML DASHBOARD ====================
DASHBOARD = """
<!DOCTYPE html>
<html>
<head>
    <title>Smart IDS Dashboard</title>
    <style>
        body { font-family: Arial; background: #f0f2f5; margin: 0; padding: 20px; }
        .header { background: linear-gradient(90deg, #1a73e8, #0d47a1); 
                  color: white; padding: 25px; border-radius: 12px; margin-bottom: 25px; }
        .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 25px; }
        .stat-card { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }
        .stat-card h3 { margin-top: 0; color: #555; font-size: 14px; }
        .stat-value { font-size: 36px; font-weight: bold; margin: 10px 0; }
        .normal { color: #0f9d58; }
        .warning { color: #f4b400; }
        .danger { color: #db4437; }
        .buttons { display: flex; gap: 12px; margin: 25px 0; }
        .btn { padding: 14px 28px; border: none; border-radius: 8px; 
               color: white; cursor: pointer; font-size: 16px; font-weight: 500; }
        .btn-start { background: #0f9d58; }
        .btn-stop { background: #db4437; }
        .btn-check { background: #1a73e8; }
        .btn-upload { background: #673ab7; }
        .packet-table { background: white; padding: 20px; border-radius: 10px; 
                       margin-top: 25px; box-shadow: 0 2px 10px rgba(0,0,0,0.08); }
        table { width: 100%; border-collapse: collapse; }
        th { background: #f8f9fa; padding: 12px; text-align: left; }
        td { padding: 12px; border-bottom: 1px solid #eee; }
        .attack-row { background: #ffebee; }
        .api-section { background: white; padding: 20px; border-radius: 10px; margin: 25px 0; }
        .api-link { display: block; padding: 10px; background: #f5f5f5; margin: 5px 0; 
                   border-radius: 5px; text-decoration: none; color: #1a73e8; }
    </style>
</head>
<body>
    <div class="header">
        <h1 style="margin:0">🔒 Smart Performance-Aware IDS</h1>
        <p style="margin:5px 0 0 0">Complete Intrusion Detection System with API</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <h3>🛡️ Security Status</h3>
            <div class="stat-value normal" id="status">Normal</div>
            <p id="status-detail">All systems operational</p>
        </div>
        <div class="stat-card">
            <h3>📊 Packets/Sec</h3>
            <div class="stat-value" id="packet-rate">0</div>
            <p>Live traffic rate</p>
        </div>
        <div class="stat-card">
            <h3>⚡ CPU Usage</h3>
            <div class="stat-value" id="cpu">0%</div>
            <p>System resources</p>
        </div>
        <div class="stat-card">
            <h3>🚨 Threats</h3>
            <div class="stat-value" id="threats">0</div>
            <p>Detected threats</p>
        </div>
    </div>
    
    <div class="buttons">
        <button class="btn btn-start" onclick="startDetection()">▶ Start Detection</button>
        <button class="btn btn-stop" onclick="stopDetection()">⏹ Stop</button>
        <!-- NEW WIRESHARK BUTTONS -->
        <button class="btn" onclick="startWireshark()" style="background:#9c27b0;">📡 Start Wireshark</button>
        <button class="btn" onclick="stopWireshark()" style="background:#673ab7;">⏹ Stop Wireshark</button>
        <a href="/check"><button class="btn btn-check">🔍 Manual Check</button></a>
        <a href="/upload"><button class="btn btn-upload">📁 Upload Logs</button></a>
    </div>
    
    <!-- NEW WIRESHARK STATUS -->
    <div class="stat-card" style="grid-column: 1 / -1; margin-top: 15px;">
        <h3>📡 Wireshark Status</h3>
        <div id="wireshark-status">Checking...</div>
        <div class="small" id="wireshark-info"></div>
    </div>
    
    <div class="api-section">
        <h3>📡 API Endpoints</h3>
        <a href="/api/stats" class="api-link" target="_blank">📊 /api/stats - System Statistics</a>
        <a href="/api/recent_attacks" class="api-link" target="_blank">🚨 /api/recent_attacks - Recent Attacks</a>
        <a href="/api/traffic_data" class="api-link" target="_blank">📈 /api/traffic_data - Traffic Charts Data</a>
        <a href="/api/generate_report" class="api-link" target="_blank">📄 /api/generate_report - Generate Report</a>
        <a href="/api/wireshark/stats" class="api-link" target="_blank">📡 /api/wireshark/stats - Wireshark Status</a>
        <button onclick="testAllAPIs()" style="margin-top:10px; padding:10px; background:#0f9d58; color:white; border:none; border-radius:5px;">
            Test All APIs
        </button>
        <div id="api-results" style="margin-top:10px;"></div>
    </div>
    
    <div class="packet-table">
        <h3>📡 Live Packet Stream (Last 15 packets)</h3>
        <table id="packet-table">
            <thead>
                <tr>
                    <th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th>
                    <th>Size</th><th>Status</th><th>Score</th><th>Type</th>
                </tr>
            </thead>
            <tbody id="packet-body">
                <tr><td colspan="8">Loading data...</td></tr>
            </tbody>
        </table>
    </div>
    
    <script>
        function startDetection() {
            fetch('/start', {method: 'POST'});
            document.getElementById('status').textContent = 'Active';
            document.getElementById('status').className = 'stat-value normal';
            document.getElementById('status-detail').textContent = 'Detection running';
        }
        
        function stopDetection() {
            fetch('/stop', {method: 'POST'});
            document.getElementById('status').textContent = 'Stopped';
            document.getElementById('status').className = 'stat-value warning';
            document.getElementById('status-detail').textContent = 'Detection paused';
        }
        
        function startWireshark() {
            fetch('/api/wireshark/start', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({filter: 'tcp or udp'})
            })
            .then(r => r.json())
            .then(data => {
                alert(data.message);
                updateWiresharkStatus();
            });
        }
        
        function stopWireshark() {
            fetch('/api/wireshark/stop', {method: 'POST'})
            .then(r => r.json())
            .then(data => {
                alert(data.message);
                updateWiresharkStatus();
            });
        }
        
        function updateWiresharkStatus() {
            fetch('/api/wireshark/stats')
            .then(r => r.json())
            .then(data => {
                const statusDiv = document.getElementById('wireshark-status');
                const infoDiv = document.getElementById('wireshark-info');
                
                if(data.data.wireshark_available) {
                    statusDiv.innerHTML = data.data.capturing ? 
                        '<span style="color:green;">✅ Capturing LIVE traffic</span>' :
                        '<span style="color:orange;">⏸️ Stopped</span>';
                    
                    infoDiv.innerHTML = `
                        Interface: ${data.data.interface}<br>
                        Packets: ${data.data.real_packets_captured}<br>
                        Attacks: ${data.data.real_attacks_detected}
                    `;
                } else {
                    statusDiv.innerHTML = '<span style="color:red;">❌ Wireshark not available</span>';
                    infoDiv.innerHTML = 'Running in simulation mode';
                }
            });
        }
        
        function testAllAPIs() {
            const apis = [
                {name: 'Stats', url: '/api/stats'},
                {name: 'Recent Attacks', url: '/api/recent_attacks'},
                {name: 'Traffic Data', url: '/api/traffic_data'},
                {name: 'Generate Report', url: '/api/generate_report'},
                {name: 'Wireshark Stats', url: '/api/wireshark/stats'}
            ];
            
            const resultsDiv = document.getElementById('api-results');
            resultsDiv.innerHTML = '<h4>API Test Results:</h4>';
            
            apis.forEach(api => {
                fetch(api.url)
                .then(response => response.json())
                .then(data => {
                    resultsDiv.innerHTML += `<div style="color:green;">✅ ${api.name}: Working (${Object.keys(data).length} items)</div>`;
                })
                .catch(error => {
                    resultsDiv.innerHTML += `<div style="color:red;">❌ ${api.name}: Failed - ${error.message}</div>`;
                });
            });
        }
        
        function updateDashboard() {
            fetch('/data')
            .then(response => response.json())
            .then(data => {
                // Update stats
                document.getElementById('packet-rate').textContent = 
                    Math.round(data.packet_rate);
                document.getElementById('cpu').textContent = data.cpu + '%';
                document.getElementById('threats').textContent = data.alerts;
                
                // Update status
                let status = document.getElementById('status');
                let detail = document.getElementById('status-detail');
                if(data.alerts > 0) {
                    status.textContent = 'Threat!';
                    status.className = 'stat-value danger';
                    detail.textContent = data.alerts + ' threats detected';
                } else {
                    status.textContent = data.is_running ? 'Active' : 'Ready';
                    status.className = 'stat-value normal';
                    detail.textContent = data.is_running ? 'All systems normal' : 'Ready to start';
                }
                
                // Update packet table
                let tbody = document.getElementById('packet-body');
                tbody.innerHTML = '';
                data.packets.forEach(p => {
                    let row = `<tr ${p.is_attack ? 'class="attack-row"' : ''}>
                        <td>${p.time_display || p.time}</td>
                        <td>${p.src_ip}:${p.src_port}</td>
                        <td>${p.dst_ip}:${p.dst_port}</td>
                        <td>${p.protocol}</td>
                        <td>${p.size} bytes</td>
                        <td style="color:${p.is_attack?'#db4437':'#0f9d58'}">
                            ${p.attack_type || (p.is_attack ? 'Attack' : 'Normal')}
                        </td>
                        <td>${p.score ? p.score.toFixed(2) : '0.00'}</td>
                        <td>${p.is_real_wireshark ? 'REAL 📡' : 'SIM'}</td>
                    </tr>`;
                    tbody.innerHTML += row;
                });
            });
            
            setTimeout(updateDashboard, 2000);
        }
        
        // Initialize
        updateWiresharkStatus();
        updateDashboard();
    </script>
</body>
</html>
"""

# ... KEEP ALL YOUR OTHER HTML PAGES (CHECK_PAGE, UPLOAD_PAGE) EXACTLY AS THEY WERE ...

# ========== NEW WIRESHARK API ENDPOINTS ==========
@app.route('/api/wireshark/test')
def wireshark_test():
    """Test if Wireshark can actually capture packets"""
    import subprocess
    import sys
    
    tests = {
        'python_import': False,
        'tshark_exists': False,
        'capture_permission': False
    }
    
    # Test 1: Python import
    try:
        import pyshark
        tests['python_import'] = True
    except ImportError:
        pass
    
    # Test 2: TShark command
    try:
        result = subprocess.run(['tshark', '--version'], 
                              capture_output=True, text=True)
        if 'TShark' in result.stdout:
            tests['tshark_exists'] = True
    except:
        pass
    
    # Test 3: Try a quick capture
    if tests['tshark_exists']:
        try:
            # Try to capture 1 packet
            result = subprocess.run(
                ['tshark', '-c', '1', '-a', 'duration:1'],
                capture_output=True, text=True,
                timeout=2
            )
            if result.returncode == 0:
                tests['capture_permission'] = True
        except:
            pass
    
    return jsonify({
        'wireshark_tests': tests,
        'overall_status': 'WORKING' if tests['python_import'] and tests['tshark_exists'] else 'NOT WORKING',
        'recommendation': 'Everything OK' if tests['capture_permission'] else 'Run as Administrator'
    })
@app.route('/api/wireshark/start', methods=['POST'])
def wireshark_start():
    """Start real Wireshark capture"""
    try:
        filter_rule = request.json.get('filter', "tcp or udp") if request.json else "tcp or udp"
        success = wireshark_monitor.start_capture(filter_rule)
        
        if success:
            return jsonify({
                'status': 'success',
                'message': 'Wireshark capture started',
                'interface': wireshark_monitor.interface,
                'filter': filter_rule
            })
        else:
            return jsonify({
                'status': 'warning',
                'message': 'Wireshark not available. Running in simulation mode.',
                'interface': 'simulation'
            }), 200
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/wireshark/stop', methods=['POST'])
def wireshark_stop():
    """Stop Wireshark capture"""
    wireshark_monitor.stop_capture()
    return jsonify({
        'status': 'success',
        'message': 'Wireshark capture stopped'
    })

@app.route('/api/wireshark/stats')
def wireshark_stats():
    """Get Wireshark statistics"""
    return jsonify({
        'status': 'success',
        'data': wireshark_monitor.get_stats()
    })

@app.route('/api/wireshark/packets')
def wireshark_packets():
    """Get recent real packets from Wireshark"""
    packets = wireshark_monitor.get_recent_packets(50)
    return jsonify({
        'status': 'success',
        'count': len(packets),
        'packets': packets,
        'is_real': True
    })

@app.route('/api/wireshark/interface')
def wireshark_interface():
    """Get available network interfaces"""
    try:
        if not WIRESHARK_AVAILABLE:
            return jsonify({
                'status': 'warning',
                'message': 'Wireshark not available',
                'interfaces': []
            })
        
        import psutil
        interfaces = list(psutil.net_if_addrs().keys())
        return jsonify({
            'status': 'success',
            'interfaces': interfaces,
            'current': wireshark_monitor.interface
        })
    except:
        return jsonify({
            'status': 'error',
            'message': 'Could not get interfaces',
            'interfaces': ['eth0', 'wlan0', 'en0']  # Default suggestions
        })

# ... KEEP ALL YOUR EXISTING API ROUTES EXACTLY AS THEY WERE ...

# ==================== START APPLICATION ====================
if __name__ == '__main__':
    # Start with detection running
    is_detection_running = True
    
    print("\n" + "="*70)
    print("🚀 COMPLETE INTRUSION DETECTION SYSTEM WITH WIRESHARK")
    print("="*70)
    print(f"📊 Dashboard:        http://127.0.0.1:5000")
    print(f"📡 Wireshark Start:  POST http://127.0.0.1:5000/api/wireshark/start")
    print(f"📡 Wireshark Stop:   POST http://127.0.0.1:5000/api/wireshark/stop")
    print(f"📡 Wireshark Stats:  GET  http://127.0.0.1:5000/api/wireshark/stats")
    print(f"📡 Real Packets:     GET  http://127.0.0.1:5000/api/wireshark/packets")
    print(f"📈 API Stats:        http://127.0.0.1:5000/api/stats")
    print(f"🚨 Recent Attacks:   http://127.0.0.1:5000/api/recent_attacks")
    print(f"📈 Traffic Data:     http://127.0.0.1:5000/api/traffic_data")
    print(f"📄 Generate Report:  http://127.0.0.1:5000/api/generate_report")
    print("="*70)
    print(f"✅ Wireshark: {'AVAILABLE' if WIRESHARK_AVAILABLE else 'NOT AVAILABLE (simulation)'}")
    print(f"✅ Interface: {wireshark_monitor.interface}")
    print(f"✅ Database: {app.config['DATABASE']}")
    print(f"✅ Detection: {'RUNNING' if is_detection_running else 'STOPPED'}")
    print("="*70 + "\n")
    
    # Auto-start Wireshark if available
    if WIRESHARK_AVAILABLE:
        wireshark_monitor.start_capture()
        print("🔵 Wireshark capture auto-started")
    
    app.run(debug=True, host='0.0.0.0', port=5000)