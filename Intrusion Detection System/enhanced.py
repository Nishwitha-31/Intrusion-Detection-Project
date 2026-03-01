import threading, time, random, math, json, socket, struct, ipaddress, base64, io, os
from collections import deque, defaultdict
from datetime import datetime, timedelta
from io import StringIO, BytesIO

from flask import Flask, request, jsonify, send_file, render_template_string
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

try:
    import psutil
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.style.use('seaborn-v0_8-darkgrid')
except Exception:
    psutil = None

app = Flask(__name__)

# ==================== ENHANCED BACKEND SYSTEMS ====================

class WiresharkSimulator:
    """Simulates Wireshark packet capture and analysis"""
    
    def __init__(self):
        self.packet_buffer = deque(maxlen=2000)
        self.protocol_stats = defaultdict(int)
        self.ip_convos = defaultdict(int)
        self.attack_patterns = []
        
        self.protocols = {6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP", 58: "ICMPv6"}
        self.services = {
            20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
            3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt"
        }
        
    def generate_packet(self, attack_type=None):
        src_ip = f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
        dst_ip = f"10.0.{random.randint(1, 254)}.{random.randint(1, 254)}"
        
        if attack_type == "ddos":
            src_ip = f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
            protocol_num = 6
            length = random.randint(1000, 1500)
        elif attack_type == "port_scan":
            protocol_num = 6
            length = random.randint(60, 100)
        else:
            protocol_num = random.choices([6, 17, 1, 58], weights=[0.5, 0.3, 0.1, 0.1])[0]
            length = random.randint(60, 1500)
        
        protocol = self.protocols.get(protocol_num, f"Proto-{protocol_num}")
        
        packet_info = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "length": length,
            "suspicious": attack_type is not None,
            "attack_type": attack_type,
            "info": "",
            "threat_level": random.choice(["low", "medium", "high"]) if attack_type else "none"
        }
        
        if protocol == "TCP":
            src_port = random.randint(1024, 65535)
            dst_port = random.choice(list(self.services.keys()) + [random.randint(1024, 65535)])
            service = self.services.get(dst_port, "Unknown")
            
            flags = []
            if random.random() < 0.8: flags.append("SYN")
            if random.random() < 0.6: flags.append("ACK")
            if random.random() < 0.1: flags.append("FIN")
            
            packet_info.update({
                "src_port": src_port,
                "dst_port": dst_port,
                "service": service,
                "flags": " ".join(flags),
                "seq": random.randint(1000, 999999),
                "window": random.randint(1000, 65535)
            })
            
            if attack_type == "syn_flood":
                packet_info["flags"] = "SYN"
                packet_info["info"] = f"SYN Flood Attack - {src_ip}:{src_port} → {dst_ip}:{dst_port}"
            else:
                packet_info["info"] = f"{src_ip}:{src_port} → {dst_ip}:{dst_port} [{flags}]"
                
        elif protocol == "UDP":
            src_port = random.randint(1024, 65535)
            dst_port = random.choice([53, 123, 161, 1900, 5353])
            packet_info.update({
                "src_port": src_port,
                "dst_port": dst_port,
                "service": self.services.get(dst_port, "Unknown")
            })
            packet_info["info"] = f"{src_ip}:{src_port} → {dst_ip}:{dst_port} Len={length}"
        
        if attack_type:
            self.attack_patterns.append({
                "time": datetime.now().isoformat(),
                "type": attack_type,
                "src": src_ip,
                "dst": dst_ip,
                "severity": packet_info["threat_level"]
            })
        
        self.packet_buffer.append(packet_info)
        self.protocol_stats[protocol] += 1
        conv_key = f"{src_ip}↔{dst_ip}"
        self.ip_convos[conv_key] += 1
        
        return packet_info
    
    def get_attack_stats(self):
        attacks_by_type = defaultdict(int)
        for attack in self.attack_patterns[-100:]:
            attacks_by_type[attack["type"]] += 1
        
        return {
            "total_attacks": len(self.attack_patterns),
            "attacks_by_type": dict(attacks_by_type),
            "recent_attacks": list(self.attack_patterns)[-10:],
            "attack_trend": self._calculate_attack_trend()
        }
    
    def _calculate_attack_trend(self):
        if len(self.attack_patterns) < 10:
            return "stable"
        recent = len([a for a in self.attack_patterns[-10:] if a["severity"] in ["high", "medium"]])
        older = len([a for a in self.attack_patterns[-20:-10] if a["severity"] in ["high", "medium"]])
        if recent > older * 1.5:
            return "increasing"
        elif recent < older * 0.5:
            return "decreasing"
        return "stable"
    
    def get_packet_summary(self, count=100):
        return list(self.packet_buffer)[-count:]

class PerformanceMonitor:
    def __init__(self):
        self.cpu_history = deque(maxlen=100)
        self.memory_history = deque(maxlen=100)
        self.anomaly_history = deque(maxlen=100)
        self.response_times = deque(maxlen=100)
        self.start_time = time.time()
        
    def get_system_metrics(self):
        metrics = {
            "timestamp": datetime.now().isoformat(),
            "uptime": round(time.time() - self.start_time, 2)
        }
        
        if psutil:
            metrics.update({
                "cpu_percent": psutil.cpu_percent(interval=0.1),
                "memory_percent": psutil.virtual_memory().percent,
                "memory_used_gb": round(psutil.virtual_memory().used / (1024**3), 2),
                "disk_percent": psutil.disk_usage('/').percent,
                "network_sent_mb": round(psutil.net_io_counters().bytes_sent / (1024**2), 2),
                "network_recv_mb": round(psutil.net_io_counters().bytes_recv / (1024**2), 2),
                "process_count": len(psutil.pids())
            })
        else:
            base_cpu = 15 + random.uniform(-5, 10)
            metrics.update({
                "cpu_percent": max(5, min(95, base_cpu + random.uniform(-10, 10))),
                "memory_percent": 45 + random.uniform(-5, 5),
                "memory_used_gb": 2.5 + random.uniform(-0.5, 0.5),
                "disk_percent": 60 + random.uniform(-5, 5),
                "network_sent_mb": 150 + random.uniform(-20, 20),
                "network_recv_mb": 180 + random.uniform(-20, 20),
                "process_count": 120 + random.randint(-10, 10)
            })
        
        self.cpu_history.append(metrics["cpu_percent"])
        self.memory_history.append(metrics["memory_percent"])
        
        if len(self.cpu_history) > 10:
            recent_avg = sum(list(self.cpu_history)[-10:]) / 10
            older_avg = sum(list(self.cpu_history)[-20:-10]) / 10 if len(self.cpu_history) >= 20 else recent_avg
            metrics["cpu_trend"] = "increasing" if recent_avg > older_avg * 1.1 else "decreasing" if recent_avg < older_avg * 0.9 else "stable"
        else:
            metrics["cpu_trend"] = "stable"
        
        metrics["efficiency_score"] = self._calculate_efficiency_score(metrics)
        return metrics
    
    def _calculate_efficiency_score(self, metrics):
        score = 100
        if metrics["cpu_percent"] > 80: score -= 20
        elif metrics["cpu_percent"] > 60: score -= 10
        if metrics["memory_percent"] > 85: score -= 15
        elif metrics["memory_percent"] > 70: score -= 5
        if metrics.get("disk_percent", 0) > 90: score -= 10
        return max(0, min(100, score))
    
    def add_anomaly_score(self, score):
        self.anomaly_history.append(score)
    
    def add_response_time(self, rt):
        self.response_times.append(rt)
    
    def get_performance_report(self):
        if not self.cpu_history:
            return {"status": "No data"}
        
        cpu_avg = sum(self.cpu_history) / len(self.cpu_history)
        memory_avg = sum(self.memory_history) / len(self.memory_history)
        
        return {
            "cpu_average": round(cpu_avg, 2),
            "memory_average": round(memory_avg, 2),
            "anomaly_count": sum(1 for a in self.anomaly_history if a > 0.7),
            "avg_response_time": round(sum(self.response_times) / len(self.response_times), 3) if self.response_times else 0,
            "system_health": "good" if cpu_avg < 70 and memory_avg < 80 else "warning" if cpu_avg < 85 and memory_avg < 90 else "critical",
            "recommendations": self._generate_recommendations(cpu_avg, memory_avg)
        }
    
    def _generate_recommendations(self, cpu_avg, memory_avg):
        recommendations = []
        if cpu_avg > 80:
            recommendations.append("Consider optimizing CPU-intensive tasks")
        if memory_avg > 85:
            recommendations.append("Memory usage is high - consider cleanup")
        if len(self.anomaly_history) > 0 and sum(1 for a in self.anomaly_history if a > 0.7) > 10:
            recommendations.append("High anomaly rate detected - review security rules")
        return recommendations if recommendations else ["System running optimally"]

class ThreatIntelligence:
    def __init__(self):
        self.ioc_feed = {
            "ips": [],
            "domains": [],
            "hashes": [],
            "updated": datetime.now().isoformat()
        }
        
    def get_recent_threats(self):
        return [
            {
                "id": "APT29-2024",
                "name": "Cozy Bear Activity",
                "severity": "Critical",
                "description": "Nobelium APT targeting cloud infrastructure",
                "first_seen": "2024-01-15",
                "indicators": ["T1566.001", "T1059.001", "T1027"]
            },
            {
                "id": "FIN7-2024",
                "name": "Carbanak Banking Trojan",
                "severity": "High",
                "description": "Financial malware targeting POS systems",
                "first_seen": "2024-02-10",
                "indicators": ["T1059.005", "T1562.001", "T1071.001"]
            },
            {
                "id": "Lazarus-2024",
                "name": "AppleJeus Campaign",
                "severity": "High",
                "description": "North Korean APT targeting cryptocurrency",
                "first_seen": "2024-01-20",
                "indicators": ["T1204.002", "T1566.002", "T1547.001"]
            }
        ]
    
    def get_ioc_feed(self):
        # Simulate IOC updates
        if random.random() < 0.3:
            new_ip = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
            if new_ip not in self.ioc_feed["ips"]:
                self.ioc_feed["ips"].append(new_ip)
            
            new_domain = f"{random.choice(['malware','phishing','botnet'])}{random.randint(100,999)}.{random.choice(['com','org','net'])}"
            if new_domain not in self.ioc_feed["domains"]:
                self.ioc_feed["domains"].append(new_domain)
            
            self.ioc_feed["updated"] = datetime.now().isoformat()
        
        return self.ioc_feed
    
    def get_vulnerability_feed(self):
        return [
            {
                "cve": "CVE-2024-12345",
                "severity": "Critical",
                "description": "Remote Code Execution in Apache HTTP Server",
                "affected": "Apache 2.4.0-2.4.58",
                "published": "2024-03-15"
            },
            {
                "cve": "CVE-2024-23456",
                "severity": "High",
                "description": "Privilege Escalation in Linux Kernel",
                "affected": "Linux Kernel 5.10-6.6",
                "published": "2024-03-10"
            }
        ]
    
    def get_threat_actors(self):
        return [
            {"name": "APT29", "country": "RU", "targets": ["Government", "IT"], "risk": "High"},
            {"name": "Lazarus Group", "country": "KP", "targets": ["Finance", "Cryptocurrency"], "risk": "High"},
            {"name": "FIN7", "country": "RU", "targets": ["Retail", "Hospitality"], "risk": "Medium"}
        ]

class ReportGenerator:
    @staticmethod
    def generate_security_report():
        packets = list(wireshark_sim.packet_buffer)[-500:]
        attack_stats = wireshark_sim.get_attack_stats()
        perf_report = perf_monitor.get_performance_report()
        
        suspicious_packets = [p for p in packets if p["suspicious"]]
        
        report = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "report_id": f"SEC-{int(time.time())}",
            "executive_summary": {
                "total_packets_analyzed": len(packets),
                "suspicious_activity": len(suspicious_packets),
                "threat_level": "High" if len(suspicious_packets) > 50 else "Medium" if len(suspicious_packets) > 20 else "Low",
                "system_health": perf_report["system_health"]
            },
            "detailed_analysis": {
                "attack_statistics": attack_stats,
                "protocol_distribution": dict(wireshark_sim.protocol_stats),
                "top_source_ips": ReportGenerator._get_top_ips(packets, "src_ip"),
                "top_destination_ips": ReportGenerator._get_top_ips(packets, "dst_ip"),
                "common_ports": ReportGenerator._get_port_distribution(packets)
            },
            "performance_metrics": perf_report,
            "ml_model_insights": {
                "accuracy": accuracy,
                "top_features": dict(list(feature_importance.items())[:5]),
                "false_positives_est": round(len(suspicious_packets) * 0.1),
                "false_negatives_est": round((len(packets) - len(suspicious_packets)) * 0.05)
            },
            "recommendations": ReportGenerator._generate_recommendations(packets, suspicious_packets, perf_report),
            "visualizations": {
                "threat_timeline": ReportGenerator._generate_threat_timeline(packets),
                "risk_breakdown": ReportGenerator._calculate_risk_breakdown(packets)
            }
        }
        
        return report
    
    @staticmethod
    def _get_top_ips(packets, field, top_n=10):
        ip_counts = defaultdict(int)
        for p in packets:
            ip_counts[p[field]] += 1
        return dict(sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:top_n])
    
    @staticmethod
    def _get_port_distribution(packets):
        port_counts = defaultdict(int)
        for p in packets:
            if "dst_port" in p:
                port_counts[p["dst_port"]] += 1
        return dict(sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:10])
    
    @staticmethod
    def _generate_recommendations(all_packets, suspicious_packets, perf_report):
        recs = []
        if len(suspicious_packets) > 30:
            recs.append("🔴 **CRITICAL**: Implement immediate firewall rules for suspicious IP ranges")
        if any(p.get("attack_type") == "ddos" for p in suspicious_packets):
            recs.append("🛡️ Enable DDoS protection and rate limiting")
        if len([p for p in suspicious_packets if p.get("dst_port") == 22]) > 10:
            recs.append("🔐 Strengthen SSH security - consider port change or key-based auth only")
        if perf_report["system_health"] == "critical":
            recs.append("⚙️ System resources critical - consider scaling infrastructure")
        recs.extend([
            "📊 Review weekly security reports for pattern analysis",
            "🔍 Consider implementing additional layer-7 inspection",
            "🔄 Keep intrusion detection rules updated with latest threat intelligence"
        ])
        return recs
    
    @staticmethod
    def _generate_threat_timeline(packets):
        hour_ago = datetime.now() - timedelta(hours=1)
        threats_by_15min = defaultdict(int)
        for p in packets:
            if p["suspicious"]:
                p_time = datetime.fromisoformat(p["timestamp"])
                if p_time > hour_ago:
                    minute_key = f"{p_time.hour}:{(p_time.minute // 15) * 15:02d}"
                    threats_by_15min[minute_key] += 1
        return dict(threats_by_15min)
    
    @staticmethod
    def _calculate_risk_breakdown(packets):
        suspicious = [p for p in packets if p["suspicious"]]
        return {
            "high_risk": len([p for p in suspicious if p.get("threat_level") == "high"]),
            "medium_risk": len([p for p in suspicious if p.get("threat_level") == "medium"]),
            "low_risk": len([p for p in suspicious if p.get("threat_level") == "low"]),
            "normal": len(packets) - len(suspicious)
        }

# Initialize systems
wireshark_sim = WiresharkSimulator()
perf_monitor = PerformanceMonitor()
threat_intel = ThreatIntelligence()

# Initialize ML Model
def generate_enhanced_logs(n=1500):
    rows = []
    attack_types = ["normal", "port_scan", "ddos", "brute_force", "data_exfil"]
    
    for i in range(n):
        is_attack = random.random() < 0.2
        
        if is_attack:
            attack = random.choice(attack_types[1:])
            if attack == "port_scan":
                packet_size = random.randint(60, 100)
                duration = random.uniform(0.01, 0.1)
                failed_logins = random.randint(3, 10)
                dst_port = random.choice([22, 23, 3389, 5900])
            elif attack == "ddos":
                packet_size = random.randint(1000, 1500)
                duration = random.uniform(0.05, 0.2)
                failed_logins = 0
                dst_port = 80
            else:
                packet_size = random.randint(500, 1200)
                duration = random.uniform(1.0, 5.0)
                failed_logins = random.randint(1, 5)
                dst_port = random.choice([22, 3306, 5432])
            label = 1
        else:
            packet_size = random.randint(40, 800)
            duration = random.uniform(0.05, 2.0)
            failed_logins = random.choices([0, 0, 0, 1], k=1)[0]
            dst_port = random.choice([80, 443, 22, 3306, 53])
            label = 0
            attack = "normal"
        
        rows.append({
            "packet_size": packet_size,
            "duration": duration,
            "src_port": random.randint(1024, 65535),
            "dst_port": dst_port,
            "failed_logins": failed_logins,
            "protocol": random.randint(0, 2),
            "time_of_day": random.randint(0, 23),
            "attack_type": attack,
            "label": label
        })
    
    return pd.DataFrame(rows)

df = generate_enhanced_logs(2000)
X = df.drop(columns=["label", "attack_type"])
y = df["label"]
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

model = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1, max_depth=10)
model.fit(X_train, y_train)
accuracy = round(model.score(X_test, y_test) * 100, 2)

feature_importance = dict(zip(X.columns, model.feature_importances_))
feature_importance = dict(sorted(feature_importance.items(), key=lambda x: x[1], reverse=True))

# Live simulation structures
SIM_RUNNING = True
SIM_QUEUE = deque(maxlen=1000)
ALERTS_QUEUE = deque(maxlen=100)

def simulate_traffic():
    while True:
        if SIM_RUNNING:
            hour = datetime.now().hour
            if 9 <= hour <= 17:
                traffic_intensity = random.uniform(0.7, 1.0)
            else:
                traffic_intensity = random.uniform(0.3, 0.6)
            
            batch_size = int(5 * traffic_intensity)
            for _ in range(batch_size):
                is_attack = random.random() < 0.15
                
                if is_attack:
                    attack_type = random.choice(["port_scan", "brute_force", "data_exfil"])
                    packet_size = random.randint(1000, 1500) if attack_type == "data_exfil" else random.randint(60, 200)
                    duration = random.uniform(0.01, 0.1) if attack_type == "port_scan" else random.uniform(2.0, 5.0)
                    failed_logins = random.randint(3, 10) if attack_type == "brute_force" else 0
                    score = random.uniform(0.7, 0.95)
                else:
                    packet_size = random.randint(40, 800)
                    duration = random.uniform(0.05, 2.0)
                    failed_logins = random.choices([0, 0, 0, 1], k=1)[0]
                    score = max(0.0, min(1.0, random.uniform(0.05, 0.3) + 
                                        (0.1 if packet_size > 1000 else 0) +
                                        (0.15 if failed_logins > 0 else 0)))
                
                rec = {
                    "ts": datetime.now().strftime("%H:%M:%S.%f")[:-3],
                    "packet_size": packet_size,
                    "duration": round(duration, 3),
                    "src_port": random.randint(1024, 65535),
                    "dst_port": random.choice([80, 443, 22, 3306, 53, 3389]),
                    "failed_logins": failed_logins,
                    "protocol": random.choice(["TCP", "UDP", "ICMP"]),
                    "score": round(score, 3),
                    "is_attack": is_attack,
                    "threat_level": "high" if score > 0.8 else "medium" if score > 0.6 else "low"
                }
                
                SIM_QUEUE.append(rec)
                
                if score > 0.7:
                    perf_monitor.add_anomaly_score(score)
                    ALERTS_QUEUE.append({
                        **rec,
                        "alert_id": f"ALT-{int(time.time())}",
                        "timestamp": datetime.now().isoformat()
                    })
        
        time.sleep(random.uniform(0.2, 0.8))

def packet_generator():
    attack_counter = 0
    while True:
        for _ in range(random.randint(3, 8)):
            wireshark_sim.generate_packet()
        
        attack_counter += 1
        if attack_counter >= random.randint(5, 15):
            attack_type = random.choice(["ddos", "port_scan", "syn_flood", None])
            if attack_type:
                for _ in range(random.randint(10, 50)):
                    wireshark_sim.generate_packet(attack_type)
            attack_counter = 0
        
        time.sleep(random.uniform(0.1, 0.5))

# Start background threads
sim_thread = threading.Thread(target=simulate_traffic, daemon=True)
sim_thread.start()
packet_thread = threading.Thread(target=packet_generator, daemon=True)
packet_thread.start()

# ==================== HTML TEMPLATES ====================

MAIN_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberShield IDS - Advanced Threat Detection</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdn.plot.ly/plotly-2.20.0.min.js"></script>
    <style>
        :root {
            --primary: #4361ee;
            --secondary: #3a0ca3;
            --success: #4cc9f0;
            --danger: #f72585;
            --warning: #f8961e;
            --dark: #1a1a2e;
            --light: #f8f9fa;
            --gradient: linear-gradient(135deg, #4361ee, #3a0ca3);
            --cyber-blue: #00f3ff;
            --matrix-green: #00ff41;
            --threat-red: #ff375f;
            --dark-bg: #0a0a0f;
        }
        
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }
        
        body {
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            color: var(--light);
            min-height: 100vh;
        }
        
        .navbar {
            position: fixed;
            top: 0;
            width: 100%;
            background: rgba(10, 10, 15, 0.95);
            backdrop-filter: blur(10px);
            z-index: 1000;
            border-bottom: 1px solid rgba(0, 243, 255, 0.2);
        }
        
        .nav-container {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1rem 2rem;
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 15px;
        }
        
        .logo-icon {
            font-size: 2rem;
            background: linear-gradient(45deg, var(--cyber-blue), var(--matrix-green));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .logo-text h1 {
            font-size: 24px;
            background: linear-gradient(45deg, #4cc9f0, #4361ee);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            font-weight: 800;
        }
        
        .nav-links {
            display: flex;
            gap: 1.5rem;
        }
        
        .nav-link {
            color: rgba(255, 255, 255, 0.7);
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 5px;
            transition: all 0.3s;
            position: relative;
        }
        
        .nav-link:hover {
            color: var(--cyber-blue);
            background: rgba(0, 243, 255, 0.1);
        }
        
        .nav-link.active {
            color: var(--cyber-blue);
            border-bottom: 2px solid var(--cyber-blue);
        }
        
        .main-container {
            margin-top: 80px;
            padding: 2rem;
        }
        
        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 20px 0;
            margin-bottom: 30px;
            border-bottom: 2px solid rgba(255,255,255,0.1);
        }
        
        .dashboard-stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .stat-card {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 25px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            transition: all 0.3s ease;
            position: relative;
            overflow: hidden;
        }
        
        .stat-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
            background: var(--gradient);
        }
        
        .stat-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 20px 40px rgba(0,0,0,0.3);
            border-color: var(--primary);
        }
        
        .stat-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }
        
        .stat-icon {
            width: 50px;
            height: 50px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 24px;
            color: white;
            background: var(--gradient);
        }
        
        .stat-value {
            font-size: 36px;
            font-weight: 800;
            margin: 10px 0;
            background: linear-gradient(45deg, #fff, #4cc9f0);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .stat-label {
            color: rgba(255,255,255,0.6);
            font-size: 14px;
        }
        
        .trend {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
        }
        
        .trend-up { background: rgba(76, 201, 240, 0.2); color: var(--success); }
        .trend-down { background: rgba(248, 150, 30, 0.2); color: var(--warning); }
        .trend-critical { background: rgba(247, 37, 133, 0.2); color: var(--danger); }
        
        .charts-container {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(500px, 1fr));
            gap: 25px;
            margin-bottom: 30px;
        }
        
        .chart-box {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 25px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }
        
        .chart-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
        }
        
        .chart-header h3 {
            font-size: 18px;
            font-weight: 600;
            color: white;
        }
        
        .chart-wrapper {
            position: relative;
            height: 250px;
        }
        
        .controls {
            display: flex;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 30px;
        }
        
        .btn {
            padding: 14px 28px;
            border: none;
            border-radius: 12px;
            font-weight: 600;
            font-size: 14px;
            cursor: pointer;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            gap: 10px;
            min-width: 180px;
        }
        
        .btn-primary {
            background: var(--gradient);
            color: white;
            box-shadow: 0 10px 25px rgba(67, 97, 238, 0.3);
        }
        
        .btn-secondary {
            background: rgba(255,255,255,0.1);
            color: white;
            border: 1px solid rgba(255,255,255,0.2);
        }
        
        .btn-danger {
            background: linear-gradient(45deg, #f72585, #ff6b9d);
            color: white;
            box-shadow: 0 10px 25px rgba(247, 37, 133, 0.3);
        }
        
        .btn-success {
            background: linear-gradient(45deg, #4cc9f0, #72efdd);
            color: white;
            box-shadow: 0 10px 25px rgba(76, 201, 240, 0.3);
        }
        
        .btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 15px 35px rgba(0,0,0,0.4);
        }
        
        .data-section {
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 25px;
            margin-bottom: 30px;
        }
        
        .table-container, .metrics-container {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 25px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }
        
        .table-container h3, .metrics-container h3 {
            margin-bottom: 20px;
            font-size: 18px;
            font-weight: 600;
            color: white;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
        }
        
        th {
            text-align: left;
            padding: 15px;
            background: rgba(255,255,255,0.05);
            font-weight: 600;
            color: var(--success);
            border-bottom: 2px solid rgba(255,255,255,0.1);
        }
        
        td {
            padding: 15px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
        }
        
        tr:hover td {
            background: rgba(255,255,255,0.03);
        }
        
        .risk-badge {
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
        }
        
        .risk-high { background: rgba(247, 37, 133, 0.2); color: #f72585; }
        .risk-medium { background: rgba(248, 150, 30, 0.2); color: #f8961e; }
        .risk-low { background: rgba(76, 201, 240, 0.2); color: #4cc9f0; }
        
        .quick-actions {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .action-card {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            text-align: center;
            cursor: pointer;
            transition: all 0.3s ease;
            border: 1px solid rgba(255,255,255,0.1);
        }
        
        .action-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 15px 30px rgba(0,0,0,0.3);
            border-color: var(--primary);
            background: rgba(67, 97, 238, 0.1);
        }
        
        .action-icon {
            font-size: 32px;
            margin-bottom: 15px;
            background: var(--gradient);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .modal {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: rgba(0,0,0,0.8);
            z-index: 1000;
            align-items: center;
            justify-content: center;
            backdrop-filter: blur(5px);
        }
        
        .modal-content {
            background: rgba(30, 41, 59, 0.95);
            border-radius: 25px;
            width: 90%;
            max-width: 900px;
            max-height: 90vh;
            overflow-y: auto;
            padding: 40px;
            position: relative;
            border: 1px solid rgba(255,255,255,0.1);
        }
        
        .close-modal {
            position: absolute;
            top: 20px;
            right: 20px;
            font-size: 28px;
            cursor: pointer;
            color: white;
        }
        
        .report-section {
            margin-bottom: 30px;
            padding: 20px;
            background: rgba(255,255,255,0.03);
            border-radius: 15px;
        }
        
        .metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }
        
        .metric-item {
            text-align: center;
            padding: 20px;
            background: rgba(255,255,255,0.05);
            border-radius: 12px;
        }
        
        .metric-value {
            font-size: 32px;
            font-weight: 800;
            margin: 10px 0;
            color: white;
        }
        
        .footer {
            text-align: center;
            padding: 30px;
            color: rgba(255,255,255,0.5);
            font-size: 14px;
            margin-top: 40px;
            border-top: 1px solid rgba(255,255,255,0.1);
        }
        
        /* Visualizations specific */
        .visualization-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(600px, 1fr));
            gap: 2rem;
            margin-bottom: 2rem;
        }
        
        .viz-card {
            background: rgba(20, 20, 30, 0.7);
            border-radius: 15px;
            padding: 1.5rem;
            border: 1px solid rgba(0, 243, 255, 0.1);
            backdrop-filter: blur(10px);
            position: relative;
            overflow: hidden;
        }
        
        .viz-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, var(--cyber-blue), var(--matrix-green));
        }
        
        .viz-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }
        
        .viz-title {
            font-size: 1.2rem;
            font-weight: 600;
            color: var(--cyber-blue);
        }
        
        .viz-controls {
            display: flex;
            gap: 0.5rem;
        }
        
        .viz-control-btn {
            background: rgba(0, 243, 255, 0.1);
            border: 1px solid rgba(0, 243, 255, 0.3);
            color: var(--cyber-blue);
            padding: 0.5rem 1rem;
            border-radius: 5px;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .viz-control-btn:hover {
            background: rgba(0, 243, 255, 0.2);
        }
        
        #network-globe {
            width: 100%;
            height: 500px;
            border-radius: 10px;
            background: rgba(0, 0, 0, 0.3);
        }
        
        .threat-flow {
            width: 100%;
            height: 400px;
        }
        
        .data-stream {
            background: rgba(0, 0, 0, 0.5);
            border-radius: 10px;
            padding: 1rem;
            font-family: monospace;
            font-size: 0.9rem;
            height: 300px;
            overflow-y: auto;
            border: 1px solid rgba(0, 255, 65, 0.1);
        }
        
        .data-line {
            padding: 0.25rem;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            color: rgba(0, 255, 65, 0.8);
        }
        
        .data-line.threat {
            color: var(--threat-red);
            background: rgba(255, 55, 95, 0.1);
        }
        
        .heatmap-container {
            width: 100%;
            height: 400px;
        }
        
        .timeline-viz {
            width: 100%;
            height: 300px;
        }
        
        .status-indicators {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-top: 2rem;
        }
        
        .status-item {
            background: rgba(255, 255, 255, 0.05);
            padding: 1rem;
            border-radius: 10px;
            border-left: 4px solid var(--cyber-blue);
        }
        
        .status-item.critical {
            border-left-color: var(--threat-red);
            animation: alert-pulse 1s infinite;
        }
        
        @keyframes alert-pulse {
            0%, 100% { background: rgba(255, 55, 95, 0.1); }
            50% { background: rgba(255, 55, 95, 0.2); }
        }
        
        @keyframes glitch {
            0% { text-shadow: 2px 2px 0px var(--cyber-blue); }
            92% { text-shadow: 2px 2px 0px var(--cyber-blue); }
            93% { text-shadow: -2px -2px 0px var(--threat-red); }
            94% { text-shadow: 2px -2px 0px var(--matrix-green); }
            95% { text-shadow: -2px 2px 0px var(--cyber-blue); }
            96% { text-shadow: 2px 2px 0px var(--cyber-blue); }
            100% { text-shadow: 2px 2px 0px var(--cyber-blue); }
        }
        
        .glitch-text {
            animation: glitch 3s infinite;
        }
        
        @media (max-width: 768px) {
            .charts-container, .data-section, .dashboard-stats {
                grid-template-columns: 1fr;
            }
            
            .controls {
                flex-direction: column;
            }
            
            .btn {
                width: 100%;
            }
            
            .visualization-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <!-- Navigation -->
    <nav class="navbar">
        <div class="nav-container">
            <div class="logo">
                <div class="logo-icon">🛡️</div>
                <div class="logo-text">
                    <h1>CyberShield IDS</h1>
                </div>
            </div>
            <div class="nav-links">
                <a href="/" class="nav-link active">Dashboard</a>
                <a href="/visualizations" class="nav-link">Visualizations</a>
                <a href="/threat-intel" class="nav-link">Threat Intel</a>
                <a href="/forensics" class="nav-link">Forensics</a>
                <a href="/incident-response" class="nav-link">IR</a>
                <a href="/threat-hunting" class="nav-link">Hunting</a>
                <a href="/settings" class="nav-link">Settings</a>
            </div>
        </div>
    </nav>

    <div class="main-container">
        <div class="header">
            <div>
                <h2 style="font-size: 28px; color: white;">Advanced Threat Detection Dashboard</h2>
                <p style="color: rgba(255,255,255,0.6);">Real-time security monitoring & threat intelligence</p>
            </div>
            <div>
                <button class="btn btn-primary" id="generateReportBtn">
                    📊 Generate Security Report
                </button>
            </div>
        </div>

        <div class="dashboard-stats">
            <div class="stat-card">
                <div class="stat-header">
                    <div class="stat-icon">🎯</div>
                    <div class="trend trend-up" id="accuracyTrend">↑ 2.5%</div>
                </div>
                <div class="stat-value" id="accuracy_val">--%</div>
                <div class="stat-label">Model Accuracy</div>
            </div>

            <div class="stat-card">
                <div class="stat-header">
                    <div class="stat-icon">⚡</div>
                    <div class="trend trend-down" id="cpuTrend">↓ Optimized</div>
                </div>
                <div class="stat-value" id="cpu_val">--%</div>
                <div class="stat-label">CPU Usage</div>
            </div>

            <div class="stat-card">
                <div class="stat-header">
                    <div class="stat-icon">💾</div>
                    <div class="trend trend-down" id="memoryTrend">↓ 1.2%</div>
                </div>
                <div class="stat-value" id="memory_val">--%</div>
                <div class="stat-label">Memory Usage</div>
            </div>

            <div class="stat-card">
                <div class="stat-header">
                    <div class="stat-icon">🚨</div>
                    <div class="trend trend-critical" id="alertsTrend">↑ 15%</div>
                </div>
                <div class="stat-value" id="alerts_val">0</div>
                <div class="stat-label">Active Alerts</div>
            </div>
        </div>

        <div class="controls">
            <button class="btn btn-primary" id="startWiresharkBtn">
                <span>📡</span> Start Wireshark Capture
            </button>
            <button class="btn btn-secondary" id="uploadLogsBtn">
                <span>📤</span> Upload Log Files
            </button>
            <button class="btn btn-success" id="startDetectionBtn">
                <span>🚀</span> Start Live Detection
            </button>
            <button class="btn btn-danger" id="emergencyStopBtn">
                <span>⏹️</span> Emergency Stop
            </button>
            <input type="file" id="fileInput" style="display:none" accept=".txt,.log,.csv">
        </div>

        <div class="charts-container">
            <div class="chart-box">
                <div class="chart-header">
                    <h3>Live Anomaly Detection</h3>
                    <div class="trend trend-up" id="anomalyTrend">Real-time</div>
                </div>
                <div class="chart-wrapper">
                    <canvas id="anomalyChart"></canvas>
                </div>
            </div>

            <div class="chart-box">
                <div class="chart-header">
                    <h3>CPU Optimization Graph</h3>
                    <div class="trend trend-down" id="optimizationTrend">Optimized</div>
                </div>
                <div class="chart-wrapper">
                    <canvas id="cpuOptimizationChart"></canvas>
                </div>
            </div>

            <div class="chart-box">
                <div class="chart-header">
                    <h3>Network Traffic Analysis</h3>
                    <div class="trend trend-up" id="trafficTrend">Normal</div>
                </div>
                <div class="chart-wrapper">
                    <canvas id="trafficChart"></canvas>
                </div>
            </div>

            <div class="chart-box">
                <div class="chart-header">
                    <h3>Threat Distribution</h3>
                    <div class="trend trend-critical" id="threatTrend">Monitoring</div>
                </div>
                <div class="chart-wrapper">
                    <canvas id="threatChart"></canvas>
                </div>
            </div>
        </div>

        <div class="data-section">
            <div class="table-container">
                <h3>Live Threat Alerts</h3>
                <div style="max-height: 400px; overflow-y: auto;">
                    <table id="threatsTable">
                        <thead>
                            <tr>
                                <th>Time</th>
                                <th>Type</th>
                                <th>Source</th>
                                <th>Destination</th>
                                <th>Risk</th>
                                <th>Score</th>
                            </tr>
                        </thead>
                        <tbody id="threatsBody"></tbody>
                    </table>
                </div>
            </div>

            <div class="metrics-container">
                <h3>System Performance</h3>
                <div class="metric-grid">
                    <div class="metric-item">
                        <div class="metric-label">Response Time</div>
                        <div class="metric-value" id="responseTime">-- ms</div>
                    </div>
                    <div class="metric-item">
                        <div class="metric-label">Packet Rate</div>
                        <div class="metric-value" id="packetRate">--/s</div>
                    </div>
                    <div class="metric-item">
                        <div class="metric-label">Uptime</div>
                        <div class="metric-value" id="uptime">--</div>
                    </div>
                    <div class="metric-item">
                        <div class="metric-label">Efficiency</div>
                        <div class="metric-value" id="efficiencyScore">--%</div>
                    </div>
                </div>
            </div>
        </div>

        <div class="quick-actions">
            <div class="action-card" onclick="window.open('/wireshark_view', '_blank')">
                <div class="action-icon">🔍</div>
                <h4>Packet Analyzer</h4>
                <p>Deep packet inspection</p>
            </div>
            <div class="action-card" onclick="window.location.href='/detect'">
                <div class="action-icon">🎯</div>
                <h4>Manual Analysis</h4>
                <p>Custom threat detection</p>
            </div>
            <div class="action-card" onclick="generateQuickReport()">
                <div class="action-icon">📋</div>
                <h4>Quick Report</h4>
                <p>Generate snapshot report</p>
            </div>
            <div class="action-card" onclick="exportData()">
                <div class="action-icon">💾</div>
                <h4>Export Data</h4>
                <p>Save analysis results</p>
            </div>
        </div>

        <!-- Report Modal -->
        <div class="modal" id="reportModal">
            <div class="modal-content">
                <div class="close-modal" onclick="closeReportModal()">×</div>
                <div style="text-align: center; margin-bottom: 30px;">
                    <h2 style="font-size: 32px; background: linear-gradient(45deg, #4cc9f0, #4361ee); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
                        Security Intelligence Report
                    </h2>
                    <p id="reportTimestamp" style="color: rgba(255,255,255,0.6);">Loading...</p>
                </div>
                
                <div class="report-section">
                    <h3>📊 Executive Summary</h3>
                    <div class="metric-grid" id="executiveMetrics"></div>
                </div>
                
                <div class="report-section">
                    <h3>🔍 Threat Analysis</h3>
                    <div id="threatAnalysis"></div>
                </div>
                
                <div class="report-section">
                    <h3>⚙️ System Performance</h3>
                    <div id="systemPerformance"></div>
                </div>
                
                <div class="report-section">
                    <h3>💡 Recommendations</h3>
                    <div id="recommendationsList"></div>
                </div>
                
                <button class="btn btn-primary" onclick="downloadReport()" style="width: 100%; margin-top: 20px;">
                    📥 Download Full Report
                </button>
            </div>
        </div>
    </div>

    <div class="footer">
        <p>CyberShield IDS v2.0 | Real-time Threat Intelligence & Anomaly Detection</p>
        <p>© 2024 Security Operations Center | All network activity is simulated for demonstration purposes</p>
    </div>

    <script>
        let anomalyChart, cpuOptimizationChart, trafficChart, threatChart;
        let anomalyData = [], cpuData = [], memoryData = [];
        
        function initializeCharts() {
            const anomalyCtx = document.getElementById('anomalyChart').getContext('2d');
            anomalyChart = new Chart(anomalyCtx, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Anomaly Score',
                        data: [],
                        borderColor: '#f72585',
                        backgroundColor: 'rgba(247, 37, 133, 0.1)',
                        borderWidth: 2,
                        tension: 0.4,
                        fill: true
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        y: { min: 0, max: 1, grid: { color: 'rgba(255,255,255,0.05)' } },
                        x: { grid: { display: false } }
                    }
                }
            });

            const cpuCtx = document.getElementById('cpuOptimizationChart').getContext('2d');
            cpuOptimizationChart = new Chart(cpuCtx, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [
                        {
                            label: 'CPU Usage',
                            data: [],
                            borderColor: '#4cc9f0',
                            backgroundColor: 'rgba(76, 201, 240, 0.1)',
                            borderWidth: 2,
                            tension: 0.3
                        },
                        {
                            label: 'Memory Usage',
                            data: [],
                            borderColor: '#f8961e',
                            backgroundColor: 'rgba(248, 150, 30, 0.1)',
                            borderWidth: 2,
                            tension: 0.3
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: { min: 0, max: 100, grid: { color: 'rgba(255,255,255,0.05)' } },
                        x: { grid: { display: false } }
                    }
                }
            });

            const trafficCtx = document.getElementById('trafficChart').getContext('2d');
            trafficChart = new Chart(trafficCtx, {
                type: 'bar',
                data: {
                    labels: ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'SSH'],
                    datasets: [{
                        label: 'Packets/Second',
                        data: [0, 0, 0, 0, 0, 0],
                        backgroundColor: [
                            'rgba(67, 97, 238, 0.8)',
                            'rgba(58, 12, 163, 0.8)',
                            'rgba(248, 150, 30, 0.8)',
                            'rgba(76, 201, 240, 0.8)',
                            'rgba(247, 37, 133, 0.8)',
                            'rgba(114, 239, 221, 0.8)'
                        ]
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } }
                }
            });

            const threatCtx = document.getElementById('threatChart').getContext('2d');
            threatChart = new Chart(threatCtx, {
                type: 'doughnut',
                data: {
                    labels: ['High Risk', 'Medium Risk', 'Low Risk', 'Normal'],
                    datasets: [{
                        data: [1, 1, 1, 10],
                        backgroundColor: [
                            'rgba(247, 37, 133, 0.8)',
                            'rgba(248, 150, 30, 0.8)',
                            'rgba(76, 201, 240, 0.8)',
                            'rgba(67, 97, 238, 0.8)'
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: '70%'
                }
            });
        }

        // Button handlers
        document.getElementById('startWiresharkBtn').addEventListener('click', () => {
            window.open('/wireshark_view', '_blank');
        });

        document.getElementById('uploadLogsBtn').addEventListener('click', () => {
            document.getElementById('fileInput').click();
        });

        document.getElementById('startDetectionBtn').addEventListener('click', () => {
            fetch('/start_sim', { method: 'POST' })
                .then(r => r.json())
                .then(data => {
                    alert('✅ Live detection started!');
                    window.location.href = '/detect';
                });
        });

        document.getElementById('emergencyStopBtn').addEventListener('click', () => {
            if (confirm('⚠️ Are you sure you want to stop all detection? This is an emergency action.')) {
                fetch('/emergency_stop', { method: 'POST' })
                    .then(r => r.json())
                    .then(data => {
                        alert('🛑 All detection stopped! System is in safe mode.');
                    });
            }
        });

        document.getElementById('generateReportBtn').addEventListener('click', () => {
            generateReport();
        });

        document.getElementById('fileInput').addEventListener('change', (ev) => {
            const file = ev.target.files[0];
            if (!file) return;
            
            const formData = new FormData();
            formData.append('logfile', file);
            
            fetch('/upload', { method: 'POST', body: formData })
                .then(r => r.text())
                .then(result => {
                    alert(`✅ File uploaded: ${result}`);
                });
        });

        function updateDashboard() {
            fetch('/dashboard_data')
                .then(response => response.json())
                .then(data => {
                    // Update metrics
                    document.getElementById('accuracy_val').textContent = `${data.accuracy}%`;
                    document.getElementById('cpu_val').textContent = `${Math.round(data.system_metrics.cpu_percent)}%`;
                    document.getElementById('memory_val').textContent = `${Math.round(data.system_metrics.memory_percent)}%`;
                    document.getElementById('alerts_val').textContent = data.alerts.length;
                    document.getElementById('efficiencyScore').textContent = `${data.system_metrics.efficiency_score}%`;
                    
                    document.getElementById('responseTime').textContent = `${data.performance.avg_response_time}ms`;
                    document.getElementById('packetRate').textContent = `${data.performance.packets_per_second}/s`;
                    document.getElementById('uptime').textContent = formatUptime(data.system_metrics.uptime);
                    
                    // Update anomaly chart
                    if (data.anomaly_scores && data.anomaly_scores.length > 0) {
                        const latestScore = data.anomaly_scores[data.anomaly_scores.length - 1];
                        anomalyData.push(latestScore);
                        
                        if (anomalyData.length > 30) {
                            anomalyData.shift();
                            anomalyChart.data.labels = Array.from({length: anomalyData.length}, (_, i) => i.toString());
                        }
                        
                        anomalyChart.data.datasets[0].data = anomalyData;
                        anomalyChart.update();
                    }
                    
                    // Update CPU optimization chart
                    cpuData.push(data.system_metrics.cpu_percent);
                    memoryData.push(data.system_metrics.memory_percent);
                    
                    if (cpuData.length > 20) {
                        cpuData.shift();
                        memoryData.shift();
                        cpuOptimizationChart.data.labels = Array.from({length: cpuData.length}, (_, i) => i.toString());
                    }
                    
                    cpuOptimizationChart.data.datasets[0].data = cpuData;
                    cpuOptimizationChart.data.datasets[1].data = memoryData;
                    cpuOptimizationChart.update();
                    
                    // Update traffic chart
                    if (data.traffic_stats) {
                        trafficChart.data.datasets[0].data = [
                            data.traffic_stats.tcp || 0,
                            data.traffic_stats.udp || 0,
                            data.traffic_stats.icmp || 0,
                            data.traffic_stats.http || 0,
                            data.traffic_stats.https || 0,
                            data.traffic_stats.ssh || 0
                        ];
                        trafficChart.update();
                    }
                    
                    // Update threat chart
                    if (data.risk_breakdown) {
                        threatChart.data.datasets[0].data = [
                            data.risk_breakdown.high || 1,
                            data.risk_breakdown.medium || 1,
                            data.risk_breakdown.low || 1,
                            data.risk_breakdown.normal || 10
                        ];
                        threatChart.update();
                    }
                    
                    // Update threats table
                    const threatsBody = document.getElementById('threatsBody');
                    threatsBody.innerHTML = '';
                    
                    data.alerts.slice(0, 8).forEach(alert => {
                        const row = document.createElement('tr');
                        const riskClass = alert.threat_level === 'high' ? 'risk-high' : 
                                         alert.threat_level === 'medium' ? 'risk-medium' : 'risk-low';
                        
                        row.innerHTML = `
                            <td>${alert.ts}</td>
                            <td>${alert.is_attack ? 'Attack' : 'Suspicious'}</td>
                            <td>${alert.src_ip || 'N/A'}</td>
                            <td>${alert.dst_ip || alert.dst_port}</td>
                            <td><span class="risk-badge ${riskClass}">${alert.threat_level}</span></td>
                            <td>${alert.score}</td>
                        `;
                        threatsBody.appendChild(row);
                    });
                    
                    // Update trend indicators
                    const cpuTrend = document.getElementById('cpuTrend');
                    cpuTrend.textContent = data.system_metrics.cpu_trend === 'increasing' ? '↑ High Load' :
                                          data.system_metrics.cpu_trend === 'decreasing' ? '↓ Optimized' : '→ Stable';
                    cpuTrend.className = `trend ${data.system_metrics.cpu_trend === 'increasing' ? 'trend-critical' : 
                                         data.system_metrics.cpu_trend === 'decreasing' ? 'trend-down' : 'trend-up'}`;
                })
                .catch(error => console.error('Dashboard update error:', error))
                .finally(() => setTimeout(updateDashboard, 1500));
        }

        function formatUptime(seconds) {
            const hours = Math.floor(seconds / 3600);
            const minutes = Math.floor((seconds % 3600) / 60);
            return `${hours}h ${minutes}m`;
        }

        function generateReport() {
            fetch('/generate_report')
                .then(response => response.json())
                .then(report => {
                    document.getElementById('reportTimestamp').textContent = report.timestamp;
                    
                    const execMetrics = document.getElementById('executiveMetrics');
                    execMetrics.innerHTML = `
                        <div class="metric-item">
                            <div class="metric-value">${report.executive_summary.total_packets_analyzed}</div>
                            <div class="metric-label">Packets Analyzed</div>
                        </div>
                        <div class="metric-item">
                            <div class="metric-value">${report.executive_summary.suspicious_activity}</div>
                            <div class="metric-label">Suspicious Events</div>
                        </div>
                        <div class="metric-item">
                            <div class="metric-value">${report.executive_summary.threat_level}</div>
                            <div class="metric-label">Threat Level</div>
                        </div>
                        <div class="metric-item">
                            <div class="metric-value">${report.executive_summary.system_health}</div>
                            <div class="metric-label">System Health</div>
                        </div>
                    `;
                    
                    const threatAnalysis = document.getElementById('threatAnalysis');
                    const attacks = report.detailed_analysis.attack_statistics;
                    threatAnalysis.innerHTML = `
                        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 15px;">
                            <div style="padding: 15px; background: rgba(255,255,255,0.05); border-radius: 10px;">
                                <h4>Total Attacks</h4>
                                <div style="font-size: 32px; font-weight: 800; color: #f72585;">${attacks.total_attacks}</div>
                            </div>
                            <div style="padding: 15px; background: rgba(255,255,255,0.05); border-radius: 10px;">
                                <h4>Attack Trend</h4>
                                <div style="font-size: 24px; font-weight: 800; color: #4cc9f0;">${attacks.attack_trend}</div>
                            </div>
                        </div>
                    `;
                    
                    const systemPerf = document.getElementById('systemPerformance');
                    const perf = report.performance_metrics;
                    systemPerf.innerHTML = `
                        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px;">
                            <div style="padding: 15px; background: rgba(255,255,255,0.05); border-radius: 10px; text-align: center;">
                                <div style="font-size: 14px; color: #888;">CPU Average</div>
                                <div style="font-size: 24px; font-weight: 800;">${perf.cpu_average}%</div>
                            </div>
                            <div style="padding: 15px; background: rgba(255,255,255,0.05); border-radius: 10px; text-align: center;">
                                <div style="font-size: 14px; color: #888;">Memory Average</div>
                                <div style="font-size: 24px; font-weight: 800;">${perf.memory_average}%</div>
                            </div>
                        </div>
                    `;
                    
                    const recList = document.getElementById('recommendationsList');
                    recList.innerHTML = report.recommendations.map(rec => 
                        `<div style="padding: 10px; background: rgba(255,255,255,0.05); margin: 5px 0; border-radius: 5px; border-left: 3px solid #4cc9f0;">
                            ${rec}
                        </div>`
                    ).join('');
                    
                    document.getElementById('reportModal').style.display = 'flex';
                });
        }

        function generateQuickReport() {
            fetch('/quick_report')
                .then(r => r.json())
                .then(report => {
                    alert(`📋 Quick Report Generated!\\n\\nThreat Level: ${report.threat_level}\\nSystem Health: ${report.system_health}\\nTotal Alerts: ${report.total_alerts}\\n\\nCheck full report for details.`);
                    generateReport();
                });
        }

        function closeReportModal() {
            document.getElementById('reportModal').style.display = 'none';
        }

        function downloadReport() {
            fetch('/download_report')
                .then(response => response.blob())
                .then(blob => {
                    const url = window.URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `CyberShield-Report-${Date.now()}.txt`;
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    window.URL.revokeObjectURL(url);
                });
        }

        function exportData() {
            fetch('/export_data')
                .then(response => response.json())
                .then(data => {
                    const dataStr = JSON.stringify(data, null, 2);
                    const dataBlob = new Blob([dataStr], {type: 'application/json'});
                    const url = window.URL.createObjectURL(dataBlob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `ids-export-${Date.now()}.json`;
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    window.URL.revokeObjectURL(url);
                });
        }

        // Initialize everything
        window.addEventListener('DOMContentLoaded', () => {
            initializeCharts();
            updateDashboard();
        });
    </script>
</body>
</html>'''

VISUALIZATIONS_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>3D Threat Visualizations - CyberShield</title>
    <script src="https://cdn.plot.ly/plotly-2.20.0.min.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            background: #0a0a0f;
            color: white;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            overflow-x: hidden;
        }
        
        .navbar {
            background: rgba(10, 10, 15, 0.95);
            padding: 1rem 2rem;
            border-bottom: 2px solid #00f3ff;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 1000;
            backdrop-filter: blur(10px);
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 15px;
        }
        
        .logo-icon {
            font-size: 2rem;
            background: linear-gradient(45deg, #00f3ff, #00ff41);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .nav-links {
            display: flex;
            gap: 1rem;
        }
        
        .nav-links a {
            color: rgba(255,255,255,0.7);
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 5px;
            transition: all 0.3s;
        }
        
        .nav-links a:hover {
            color: #00f3ff;
            background: rgba(0,243,255,0.1);
        }
        
        .nav-links a.active {
            color: #00f3ff;
            background: rgba(0,243,255,0.2);
            border-bottom: 2px solid #00f3ff;
        }
        
        .main-container {
            padding: 20px;
            width: 100%;
            max-width: 100%;
        }
        
        /* BIG GLOBE SECTION - TAKES FULL WIDTH */
        .globe-section {
            width: 100%;
            margin-bottom: 30px;
        }
        
        .globe-card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 20px;
            padding: 20px;
            border: 1px solid #00f3ff;
            box-shadow: 0 0 30px rgba(0, 243, 255, 0.2);
            backdrop-filter: blur(10px);
        }
        
        .globe-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
            padding: 0 10px;
        }
        
        .globe-title {
            color: #00f3ff;
            font-size: 2rem;
            font-weight: bold;
            text-shadow: 0 0 10px #00f3ff;
        }
        
        .globe-controls button {
            background: rgba(0, 243, 255, 0.2);
            border: 1px solid #00f3ff;
            color: white;
            padding: 10px 25px;
            margin-left: 15px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 1rem;
            transition: all 0.3s;
        }
        
        .globe-controls button:hover {
            background: #00f3ff;
            color: black;
            transform: scale(1.05);
        }
        
        #network-globe {
            width: 100%;
            height: 700px;  /* BIG GLOBE */
            border-radius: 15px;
            background: rgba(0,0,0,0.3);
        }
        
        /* 2-COLUMN GRID FOR OTHER VISUALIZATIONS */
        .viz-grid-2col {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 25px;
            margin-bottom: 25px;
        }
        
        .viz-card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 20px;
            padding: 20px;
            border: 1px solid #00f3ff33;
            backdrop-filter: blur(10px);
            transition: all 0.3s;
        }
        
        .viz-card:hover {
            border-color: #00f3ff;
            box-shadow: 0 0 20px rgba(0, 243, 255, 0.3);
        }
        
        .viz-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 1px solid #00f3ff33;
        }
        
        .viz-title {
            color: #00f3ff;
            font-size: 1.3rem;
            font-weight: 600;
        }
        
        .viz-controls button {
            background: rgba(0, 243, 255, 0.1);
            border: 1px solid #00f3ff;
            color: white;
            padding: 5px 15px;
            margin-left: 10px;
            border-radius: 5px;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .viz-controls button:hover {
            background: #00f3ff;
            color: black;
        }
        
        /* BIGGER CHARTS */
        .chart-container {
            width: 100%;
            height: 400px;  /* BIGGER CHARTS */
        }
        
        /* DATA STREAM - BIGGER */
        .data-stream {
            background: #0a0a0f;
            border-radius: 15px;
            padding: 20px;
            height: 400px;
            overflow-y: auto;
            font-family: 'Courier New', monospace;
            font-size: 14px;
            border: 1px solid #00ff41;
            box-shadow: inset 0 0 20px rgba(0,255,65,0.1);
        }
        
        .data-line {
            padding: 5px;
            border-bottom: 1px solid #333;
            color: #00ff41;
            transition: all 0.2s;
        }
        
        .data-line.threat {
            color: #ff375f;
            background: rgba(255,55,95,0.1);
            border-left: 3px solid #ff375f;
            padding-left: 10px;
        }
        
        .data-line:hover {
            background: rgba(255,255,255,0.05);
        }
        
        /* STATUS CARDS - BIGGER */
        .status-cards {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 20px;
            margin-top: 25px;
        }
        
        .status-card {
            background: linear-gradient(135deg, rgba(20,20,30,0.9), rgba(10,10,20,0.9));
            padding: 25px;
            border-radius: 15px;
            border-left: 5px solid #00f3ff;
            backdrop-filter: blur(10px);
            text-align: center;
            transition: all 0.3s;
        }
        
        .status-card.critical {
            border-left-color: #ff375f;
            animation: pulse 1.5s infinite;
        }
        
        .status-card h3 {
            color: #00f3ff;
            font-size: 1.1rem;
            margin-bottom: 15px;
            text-transform: uppercase;
            letter-spacing: 2px;
        }
        
        .status-card p {
            font-size: 2.5rem;
            font-weight: bold;
            margin: 0;
            text-shadow: 0 0 10px currentColor;
        }
        
        @keyframes pulse {
            0%, 100% { background: rgba(255,55,95,0.1); }
            50% { background: rgba(255,55,95,0.2); }
        }
        
        .glitch-text {
            animation: glitch 3s infinite;
        }
        
        @keyframes glitch {
            0%, 100% { text-shadow: 2px 2px 0 #00f3ff; }
            92% { text-shadow: 2px 2px 0 #00f3ff; }
            93% { text-shadow: -2px -2px 0 #ff375f; }
            94% { text-shadow: 2px -2px 0 #00ff41; }
            95% { text-shadow: -2px 2px 0 #00f3ff; }
            96% { text-shadow: 2px 2px 0 #00f3ff; }
        }
        
        @media (max-width: 1200px) {
            .viz-grid-2col, .status-cards {
                grid-template-columns: 1fr;
            }
            
            #network-globe {
                height: 500px;
            }
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="logo">
            <div class="logo-icon">🛡️</div>
            <h1 class="glitch-text">CyberShield <span style="color: #00ff41;">VISUAL</span></h1>
        </div>
        <div class="nav-links">
            <a href="/">Dashboard</a>
            <a href="/visualizations" class="active">Visualizations</a>
            <a href="/threat-intel">Threat Intel</a>
            <a href="/forensics">Forensics</a>
            <a href="/incident-response">IR</a>
            <a href="/threat-hunting">Hunting</a>
        </div>
    </nav>

    <div class="main-container">
        <!-- BIG GLOBE SECTION - FULL WIDTH -->
        <div class="globe-section">
            <div class="globe-card">
                <div class="globe-header">
                    <h1 class="globe-title">🌍 GLOBAL THREAT MAP - REAL TIME</h1>
                    <div class="globe-controls">
                        <button onclick="rotateGlobe()">🔄 ROTATE</button>
                        <button onclick="toggleThreats()">🚨 SHOW THREATS</button>
                        <button onclick="zoomGlobe()">🔍 ZOOM</button>
                    </div>
                </div>
                <div id="network-globe"></div>
            </div>
        </div>

        <!-- 2-COLUMN GRID FOR THREAT FLOW AND DATA STREAM -->
        <div class="viz-grid-2col">
            <!-- Threat Flow -->
            <div class="viz-card">
                <div class="viz-header">
                    <h2 class="viz-title">🌊 ATTACK FLOW ANALYSIS</h2>
                    <div class="viz-controls">
                        <button onclick="updateThreatFlow('fast')">⚡ FAST</button>
                        <button onclick="updateThreatFlow('normal')">⏱️ NORMAL</button>
                    </div>
                </div>
                <div id="threat-flow" class="chart-container"></div>
            </div>

            <!-- Live Data Stream -->
            <div class="viz-card">
                <div class="viz-header">
                    <h2 class="viz-title">📡 LIVE SECURITY DATA STREAM</h2>
                    <div class="viz-controls">
                        <button onclick="clearStream()">🗑️ CLEAR</button>
                        <button onclick="toggleStream()">⏯️ PLAY/PAUSE</button>
                    </div>
                </div>
                <div class="data-stream" id="data-stream"></div>
            </div>
        </div>

        <!-- 2-COLUMN GRID FOR HEATMAP AND TIMELINE -->
        <div class="viz-grid-2col">
            <!-- Attack Heatmap -->
            <div class="viz-card">
                <div class="viz-header">
                    <h2 class="viz-title">🔥 ATTACK ORIGIN HEATMAP</h2>
                    <div class="viz-controls">
                        <button onclick="updateHeatmap('24h')">24H</button>
                        <button onclick="updateHeatmap('7d')">7D</button>
                        <button onclick="updateHeatmap('30d')">30D</button>
                    </div>
                </div>
                <div id="heatmap" class="chart-container"></div>
            </div>

            <!-- Timeline -->
            <div class="viz-card">
                <div class="viz-header">
                    <h2 class="viz-title">⏳ THREAT ACTIVITY TIMELINE</h2>
                    <div class="viz-controls">
                        <button onclick="updateTimeline('hour')">1H</button>
                        <button onclick="updateTimeline('day')">24H</button>
                        <button onclick="updateTimeline('week')">1W</button>
                    </div>
                </div>
                <div id="timeline" class="chart-container"></div>
            </div>
        </div>

        <!-- STATUS CARDS - BIGGER -->
        <div class="status-cards">
            <div class="status-card">
                <h3>🌐 ACTIVE CONNECTIONS</h3>
                <p id="active-conn" style="color: #00f3ff;">0</p>
            </div>
            <div class="status-card" id="threat-status">
                <h3>🚨 THREAT LEVEL</h3>
                <p id="threat-level" style="color: #ff375f;">LOW</p>
            </div>
            <div class="status-card">
                <h3>⚡ PROCESSING SPEED</h3>
                <p id="proc-speed" style="color: #00ff41;">0/s</p>
            </div>
            <div class="status-card">
                <h3>🔍 DETECTIONS</h3>
                <p id="detections-count" style="color: #ff9e00;">0</p>
            </div>
        </div>
    </div>

    <script>
        // ========== BIG GLOBE FUNCTION ==========
        function initGlobe() {
            console.log("Creating BIG globe...");
            
            var radius = 10; // BIGGER RADIUS
            
            // Create sphere surface
            var x = [], y = [], z = [];
            for (var i = 0; i <= 50; i++) {
                var rowx = [], rowy = [], rowz = [];
                var phi = i * Math.PI / 50;
                for (var j = 0; j <= 100; j++) {
                    var theta = j * 2 * Math.PI / 100;
                    rowx.push(radius * Math.sin(phi) * Math.cos(theta));
                    rowy.push(radius * Math.sin(phi) * Math.sin(theta));
                    rowz.push(radius * Math.cos(phi));
                }
                x.push(rowx);
                y.push(rowy);
                z.push(rowz);
            }
            
            // Major cities with coordinates (longitude, latitude)
            var cities = [
                // Americas
                {lon: -74.006, lat: 40.7128, name: "NEW YORK", threat: 0.9, size: 15},
                {lon: -118.2437, lat: 34.0522, name: "LOS ANGELES", threat: 0.7, size: 13},
                {lon: -87.6298, lat: 41.8781, name: "CHICAGO", threat: 0.6, size: 12},
                {lon: -79.3832, lat: 43.6532, name: "TORONTO", threat: 0.5, size: 11},
                {lon: -99.1332, lat: 19.4326, name: "MEXICO CITY", threat: 0.8, size: 14},
                {lon: -80.1918, lat: 25.7617, name: "MIAMI", threat: 0.6, size: 10},
                {lon: -122.4194, lat: 37.7749, name: "SAN FRANCISCO", threat: 0.8, size: 13},
                {lon: -46.6333, lat: -23.5505, name: "SAO PAULO", threat: 0.7, size: 12},
                {lon: -58.3816, lat: -34.6037, name: "BUENOS AIRES", threat: 0.5, size: 11},
                
                // Europe
                {lon: -0.1278, lat: 51.5074, name: "LONDON", threat: 0.9, size: 15},
                {lon: 2.3522, lat: 48.8566, name: "PARIS", threat: 0.8, size: 14},
                {lon: 13.4050, lat: 52.5200, name: "BERLIN", threat: 0.6, size: 12},
                {lon: 12.4964, lat: 41.9028, name: "ROME", threat: 0.5, size: 11},
                {lon: -3.7038, lat: 40.4168, name: "MADRID", threat: 0.6, size: 11},
                {lon: 37.6173, lat: 55.7558, name: "MOSCOW", threat: 0.8, size: 14},
                {lon: 30.5238, lat: 50.4501, name: "KYIV", threat: 0.7, size: 12},
                
                // Asia
                {lon: 139.6917, lat: 35.6895, name: "TOKYO", threat: 0.9, size: 15},
                {lon: 116.4074, lat: 39.9042, name: "BEIJING", threat: 0.8, size: 14},
                {lon: 121.4737, lat: 31.2304, name: "SHANGHAI", threat: 0.7, size: 13},
                {lon: 114.1694, lat: 22.3193, name: "HONG KONG", threat: 0.8, size: 13},
                {lon: 126.9780, lat: 37.5665, name: "SEOUL", threat: 0.6, size: 12},
                {lon: 77.1025, lat: 28.7041, name: "DELHI", threat: 0.7, size: 13},
                {lon: 72.8777, lat: 19.0760, name: "MUMBAI", threat: 0.6, size: 12},
                {lon: 100.5018, lat: 13.7563, name: "BANGKOK", threat: 0.5, size: 11},
                {lon: 55.2708, lat: 25.2048, name: "DUBAI", threat: 0.7, size: 12},
                
                // Africa
                {lon: 31.2357, lat: 30.0444, name: "CAIRO", threat: 0.6, size: 12},
                {lon: 28.0473, lat: -26.1952, name: "JOHANNESBURG", threat: 0.5, size: 11},
                {lon: 18.4241, lat: -33.9249, name: "CAPE TOWN", threat: 0.4, size: 10},
                {lon: 36.8219, lat: -1.2921, name: "NAIROBI", threat: 0.5, size: 10},
                
                // Australia
                {lon: 151.2093, lat: -33.8688, name: "SYDNEY", threat: 0.6, size: 12},
                {lon: 144.9631, lat: -37.8136, name: "MELBOURNE", threat: 0.5, size: 11},
            ];
            
            // Convert cities to 3D points
            var nodes = [];
            cities.forEach(function(city) {
                var lon = city.lon * Math.PI / 180;
                var lat = city.lat * Math.PI / 180;
                
                var x = radius * Math.cos(lat) * Math.cos(lon);
                var y = radius * Math.sin(lat);
                var z = radius * Math.cos(lat) * Math.sin(lon);
                
                nodes.push({
                    x: x, y: y, z: z,
                    name: city.name,
                    threat: city.threat,
                    size: city.size
                });
            });
            
            // Sphere trace
            var sphereTrace = {
                type: 'surface',
                x: x, y: y, z: z,
                opacity: 0.2,
                colorscale: [[0, '#0066cc'], [1, '#00a8ff']],
                showscale: false,
                lighting: { ambient: 0.5, diffuse: 0.8 }
            };
            
            // City dots trace
            var dotsTrace = {
                type: 'scatter3d',
                mode: 'markers+text',
                x: nodes.map(n => n.x),
                y: nodes.map(n => n.y),
                z: nodes.map(n => n.z),
                text: nodes.map(n => n.name),
                textposition: 'top center',
                textfont: { size: 10, color: 'white' },
                marker: {
                    size: nodes.map(n => n.size),
                    color: nodes.map(n => n.threat > 0.7 ? '#ff375f' : n.threat > 0.4 ? '#ff9e00' : '#00f3ff'),
                    opacity: 0.9,
                    line: { color: 'white', width: 1 }
                }
            };
            
            var layout = {
                title: {
                    text: '🌍 GLOBAL THREAT INTELLIGENCE MAP',
                    font: { color: 'white', size: 20, family: 'Arial Black' }
                },
                paper_bgcolor: 'rgba(0,0,0,0)',
                plot_bgcolor: 'rgba(0,0,0,0)',
                scene: {
                    xaxis: { visible: false, range: [-radius-2, radius+2] },
                    yaxis: { visible: false, range: [-radius-2, radius+2] },
                    zaxis: { visible: false, range: [-radius-2, radius+2] },
                    camera: {
                        eye: { x: radius*1.8, y: radius*1.8, z: radius*1.2 },
                        center: { x: 0, y: 0, z: 0 }
                    },
                    aspectmode: 'cube'
                },
                margin: { l: 0, r: 0, t: 40, b: 0 },
                showlegend: false
            };
            
            Plotly.newPlot('network-globe', [sphereTrace, dotsTrace], layout, {responsive: true});
            
            // Auto-rotate
            var angle = 0;
            setInterval(function() {
                angle += 0.005;
                Plotly.relayout('network-globe', {
                    'scene.camera': {
                        eye: {
                            x: radius * 1.8 * Math.sin(angle),
                            y: radius * 1.8 * Math.cos(angle),
                            z: radius * 1.2
                        },
                        center: { x: 0, y: 0, z: 0 }
                    }
                });
            }, 100);
        }
        
        
        // ========== THREAT FLOW ==========
        function initThreatFlow() {
            var data = [{
                type: 'sankey',
                node: {
                    pad: 20,
                    thickness: 25,
                    line: { color: 'black', width: 0.5 },
                    label: ["EXTERNAL", "INTERNAL", "DDoS", "PORT SCAN", "MALWARE", 
                           "BRUTE FORCE", "BLOCKED", "ALERTED", "IGNORED"],
                    color: ["#ff375f", "#00f3ff", "#ff9e00", "#4cc9f0", "#f72585",
                           "#ff6b9d", "#00ff41", "#ff375f", "#666666"]
                },
                link: {
                    source: [0, 0, 0, 1, 1, 2, 3, 4, 5],
                    target: [1, 2, 3, 4, 5, 6, 6, 7, 7],
                    value: [20, 15, 12, 18, 10, 8, 12, 15, 9]
                }
            }];
            
            var layout = {
                font: { color: 'white', size: 12 },
                paper_bgcolor: 'rgba(0,0,0,0)',
                plot_bgcolor: 'rgba(0,0,0,0)',
                height: 350
            };
            
            Plotly.newPlot('threat-flow', data, layout);
        }
        
        // ========== HEATMAP ==========
        function initHeatmap() {
            var hours = [];
            for (var i = 0; i < 24; i++) {
                hours.push(i.toString().padStart(2, '0') + ':00');
            }
            
            var days = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'];
            var z = [];
            
            for (var d = 0; d < 7; d++) {
                z.push([]);
                for (var h = 0; h < 24; h++) {
                    var value;
                    if (d < 5) { // Weekday
                        if (h >= 8 && h <= 18) {
                            value = Math.floor(Math.random() * 70 + 30);
                        } else {
                            value = Math.floor(Math.random() * 20);
                        }
                    } else { // Weekend
                        value = Math.floor(Math.random() * 15);
                    }
                    z[d].push(value);
                }
            }
            
            var data = [{
                z: z,
                x: hours,
                y: days,
                type: 'heatmap',
                colorscale: [
                    [0, '#000044'],
                    [0.2, '#0066cc'],
                    [0.4, '#00f3ff'],
                    [0.6, '#ff9e00'],
                    [0.8, '#ff375f'],
                    [1, '#ff0000']
                ],
                showscale: true
            }];
            
            var layout = {
                title: 'ATTACK FREQUENCY HEATMAP',
                paper_bgcolor: 'rgba(0,0,0,0)',
                plot_bgcolor: 'rgba(0,0,0,0)',
                font: { color: 'white' },
                height: 350,
                xaxis: { tickangle: -45 }
            };
            
            Plotly.newPlot('heatmap', data, layout);
        }
        
        // ========== TIMELINE ==========
        function initTimeline() {
            var times = [];
            var threats = [];
            
            for (var i = 23; i >= 0; i--) {
                var hour = (new Date().getHours() - i + 24) % 24;
                times.push(hour.toString().padStart(2, '0') + ':00');
                
                if (hour >= 9 && hour <= 17) {
                    threats.push(Math.floor(Math.random() * 40 + 30));
                } else {
                    threats.push(Math.floor(Math.random() * 20 + 5));
                }
            }
            
            var data = [{
                x: times,
                y: threats,
                type: 'scatter',
                mode: 'lines+markers',
                line: { color: '#00f3ff', width: 3 },
                marker: { 
                    color: threats.map(t => t > 50 ? '#ff375f' : '#00f3ff'),
                    size: 8
                },
                fill: 'tozeroy',
                fillcolor: 'rgba(0,243,255,0.1)'
            }];
            
            var layout = {
                title: '24-HOUR THREAT ACTIVITY',
                paper_bgcolor: 'rgba(0,0,0,0)',
                plot_bgcolor: 'rgba(0,0,0,0)',
                font: { color: 'white' },
                height: 350,
                xaxis: { tickangle: -45 },
                yaxis: { title: 'Threat Count' }
            };
            
            Plotly.newPlot('timeline', data, layout);
        }
        
        // ========== LIVE DATA STREAM ==========
        var streamInterval;
        var streamRunning = true;
        
        function startDataStream() {
            var stream = document.getElementById('data-stream');
            var protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'SSH', 'DNS', 'FTP'];
            var threats = ['DDoS', 'PORT SCAN', 'MALWARE', 'BRUTE FORCE', 'DATA EXFIL'];
            
            streamInterval = setInterval(function() {
                var now = new Date();
                var time = now.getHours().toString().padStart(2,'0') + ':' +
                          now.getMinutes().toString().padStart(2,'0') + ':' +
                          now.getSeconds().toString().padStart(2,'0');
                
                var protocol = protocols[Math.floor(Math.random() * protocols.length)];
                var isThreat = Math.random() > 0.7;
                
                var srcIP = '192.168.' + Math.floor(Math.random()*255) + '.' + Math.floor(Math.random()*255);
                var dstIP = '10.0.' + Math.floor(Math.random()*255) + '.' + Math.floor(Math.random()*255);
                var srcPort = Math.floor(Math.random() * 60000 + 1024);
                var dstPort = Math.floor(Math.random() * 60000 + 1024);
                
                var line = document.createElement('div');
                line.className = 'data-line' + (isThreat ? ' threat' : '');
                
                if (isThreat) {
                    var threatType = threats[Math.floor(Math.random() * threats.length)];
                    line.innerHTML = '<span style="color:#ff375f;">🚨 [' + time + '] ' + protocol + 
                                    ' | ' + srcIP + ':' + srcPort + ' → ' + dstIP + ':' + dstPort + 
                                    ' | <strong>' + threatType + '</strong></span>';
                } else {
                    line.innerHTML = '<span style="color:#00ff41;">✓ [' + time + '] ' + protocol + 
                                    ' | ' + srcIP + ':' + srcPort + ' → ' + dstIP + ':' + dstPort + 
                                    ' | Normal Traffic</span>';
                }
                
                stream.appendChild(line);
                stream.scrollTop = stream.scrollHeight;
                
                while (stream.children.length > 100) {
                    stream.removeChild(stream.firstChild);
                }
            }, 300);
        }
        
        // ========== CONTROL FUNCTIONS ==========
        function rotateGlobe() {
            Plotly.relayout('network-globe', {
                'scene.camera': {
                    eye: { x: 15 * Math.random(), y: 15 * Math.random(), z: 8 },
                    center: { x: 0, y: 0, z: 0 }
                }
            });
        }
        
        function toggleThreats() {
            alert('🔴 Highlighting threat nodes');
        }
        
        function zoomGlobe() {
            Plotly.relayout('network-globe', {
                'scene.camera': { eye: { x: 20, y: 5, z: 5 } }
            });
        }
        
        function updateThreatFlow(speed) {
            initThreatFlow();
        }
        
        function updateHeatmap(range) {
            initHeatmap();
        }
        
        function updateTimeline(range) {
            initTimeline();
        }
        
        function clearStream() {
            document.getElementById('data-stream').innerHTML = '';
        }
        
        function toggleStream() {
            if (streamRunning) {
                clearInterval(streamInterval);
                streamRunning = false;
            } else {
                startDataStream();
                streamRunning = true;
            }
        }
        
        // ========== UPDATE STATUS ==========
        function updateStatus() {
            fetch('/dashboard_data')
                .then(response => response.json())
                .then(data => {
                    document.getElementById('active-conn').textContent = 
                        (data.traffic_stats.tcp + data.traffic_stats.udp) + '';
                    
                    var threatLevel = data.risk_breakdown.high > 5 ? 'HIGH' : 
                                     data.risk_breakdown.high > 2 ? 'MEDIUM' : 'LOW';
                    document.getElementById('threat-level').textContent = threatLevel;
                    
                    var threatStatus = document.getElementById('threat-status');
                    if (threatLevel === 'HIGH') {
                        threatStatus.classList.add('critical');
                    } else {
                        threatStatus.classList.remove('critical');
                    }
                    
                    document.getElementById('proc-speed').textContent = 
                        data.performance.packets_per_second + '/s';
                    document.getElementById('detections-count').textContent = 
                        data.alerts.length;
                })
                .catch(error => console.log('Status update error:', error));
            
            setTimeout(updateStatus, 3000);
        }
        
        // ========== INITIALIZE ==========
        window.onload = function() {
            initGlobe();
            initThreatFlow();
            initHeatmap();
            initTimeline();
            startDataStream();
            updateStatus();
            
            // Auto-rotate globe every 3 seconds
            setInterval(rotateGlobe, 3000);
        };
    </script>
</body>
</html>'''
 

THREAT_INTEL_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Threat Intelligence - CyberShield</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            background: #0a0a0f;
            color: white;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }
        
        .navbar {
            background: rgba(10, 10, 15, 0.95);
            padding: 1rem 2rem;
            border-bottom: 2px solid #00f3ff;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 1000;
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 15px;
        }
        
        .logo-icon {
            font-size: 2rem;
            background: linear-gradient(45deg, #00f3ff, #00ff41);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .nav-links a {
            color: white;
            text-decoration: none;
            margin-left: 20px;
            padding: 8px 15px;
            border-radius: 5px;
        }
        
        .nav-links a:hover {
            background: #00f3ff33;
            color: #00f3ff;
        }
        
        .nav-links a.active {
            background: #00f3ff33;
            color: #00f3ff;
            border-bottom: 2px solid #00f3ff;
        }
        
        .main-container {
            padding: 2rem;
            max-width: 1400px;
            margin: 0 auto;
        }
        
        h1 {
            color: #00f3ff;
            margin-bottom: 2rem;
            font-size: 2.5rem;
            text-shadow: 0 0 10px #00f3ff;
        }
        
        .threat-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(350px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .threat-card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 15px;
            padding: 1.5rem;
            border: 1px solid #00f3ff33;
            transition: all 0.3s;
            backdrop-filter: blur(10px);
        }
        
        .threat-card:hover {
            transform: translateY(-5px);
            border-color: #00f3ff;
            box-shadow: 0 0 30px rgba(0,243,255,0.3);
        }
        
        .threat-card.critical { border-left: 5px solid #ff375f; }
        .threat-card.high { border-left: 5px solid #ff9e00; }
        .threat-card.medium { border-left: 5px solid #4cc9f0; }
        
        .threat-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }
        
        .threat-id {
            font-family: monospace;
            color: #00f3ff;
            font-size: 0.9rem;
        }
        
        .threat-severity {
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.8rem;
            font-weight: 600;
        }
        
        .severity-critical { background: #ff375f33; color: #ff375f; }
        .severity-high { background: #ff9e0033; color: #ff9e00; }
        .severity-medium { background: #4cc9f033; color: #4cc9f0; }
        
        .ioc-list {
            margin-top: 2rem;
        }
        
        .ioc-section {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 15px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
            border: 1px solid #00f3ff33;
        }
        
        .ioc-section h3 {
            color: #00f3ff;
            margin-bottom: 1rem;
        }
        
        .ioc-items {
            display: flex;
            flex-wrap: wrap;
            gap: 0.8rem;
            margin-top: 0.5rem;
            min-height: 50px;
        }
        
        .ioc-tag {
            background: rgba(0, 243, 255, 0.1);
            border: 1px solid #00f3ff;
            color: #00f3ff;
            padding: 0.5rem 1rem;
            border-radius: 25px;
            font-size: 0.9rem;
            font-family: monospace;
            transition: all 0.3s;
        }
        
        .ioc-tag:hover {
            background: #00f3ff;
            color: black;
            transform: scale(1.05);
        }
        
        .threat-actor-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1rem;
            margin-top: 1rem;
        }
        
        .actor-card {
            background: rgba(20, 20, 30, 0.8);
            padding: 1.5rem;
            border-radius: 10px;
            border-left: 4px solid #00ff41;
            transition: all 0.3s;
        }
        
        .actor-card:hover {
            transform: translateX(5px);
            border-left-color: #00f3ff;
        }
        
        .loading {
            color: #00f3ff;
            text-align: center;
            padding: 2rem;
            font-size: 1.2rem;
        }
        
        .update-time {
            color: rgba(255,255,255,0.5);
            font-size: 0.9rem;
            margin-top: 1rem;
            text-align: right;
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="logo">
            <div class="logo-icon">🛡️</div>
            <h1>CyberShield <span style="color: #00ff41;">INTEL</span></h1>
        </div>
        <div class="nav-links">
            <a href="/">Dashboard</a>
            <a href="/visualizations">Visualizations</a>
            <a href="/threat-intel" class="active">Threat Intel</a>
            <a href="/forensics">Forensics</a>
            <a href="/incident-response">IR</a>
            <a href="/threat-hunting">Hunting</a>
        </div>
    </nav>

    <div class="main-container">
        <h1>🔍 Threat Intelligence Center</h1>
        
        <!-- Recent Threats Section -->
        <h2 style="color: #00f3ff; margin-bottom: 1rem;">🚨 Active Threat Campaigns</h2>
        <div class="threat-grid" id="threatsGrid">
            <div class="loading">Loading threat intelligence...</div>
        </div>
        
        <!-- IOCs Section -->
        <h2 style="color: #00f3ff; margin: 2rem 0 1rem 0;">📋 Indicators of Compromise (IOC)</h2>
        <div class="ioc-list">
            <div class="ioc-section">
                <h3>🌐 Malicious IP Addresses</h3>
                <div class="ioc-items" id="ioc-ips">
                    <div class="loading">Loading IPs...</div>
                </div>
            </div>
            
            <div class="ioc-section">
                <h3>🔗 Suspicious Domains</h3>
                <div class="ioc-items" id="ioc-domains">
                    <div class="loading">Loading domains...</div>
                </div>
            </div>
            
            <div class="ioc-section">
                <h3>🔑 File Hashes (SHA256)</h3>
                <div class="ioc-items" id="ioc-hashes">
                    <div class="loading">Loading hashes...</div>
                </div>
            </div>
        </div>
        
        <!-- Threat Actors Section -->
        <h2 style="color: #00f3ff; margin: 2rem 0 1rem 0;">🎯 Threat Actors</h2>
        <div class="threat-actor-grid" id="threat-actors">
            <div class="loading">Loading threat actors...</div>
        </div>
        
        <div class="update-time" id="updateTime"></div>
    </div>

    <script>
        console.log("Threat Intel page loaded");
        
        function loadThreatIntel() {
            console.log("Fetching threat intelligence data...");
            
            fetch('/api/v1/threat-intel')
                .then(response => {
                    console.log("Response received:", response);
                    return response.json();
                })
                .then(data => {
                    console.log("Data received:", data);
                    
                    // Update last update time
                    document.getElementById('updateTime').innerHTML = 
                        'Last updated: ' + new Date().toLocaleTimeString();
                    
                    // Load threats
                    const threatsGrid = document.getElementById('threatsGrid');
                    threatsGrid.innerHTML = '';
                    
                    if (data.recent_threats && data.recent_threats.length > 0) {
                        data.recent_threats.forEach(threat => {
                            const card = document.createElement('div');
                            card.className = `threat-card ${threat.severity.toLowerCase()}`;
                            
                            card.innerHTML = `
                                <div class="threat-header">
                                    <span class="threat-id">${threat.id}</span>
                                    <span class="threat-severity severity-${threat.severity.toLowerCase()}">${threat.severity}</span>
                                </div>
                                <h3 style="margin-bottom: 0.5rem;">${threat.name}</h3>
                                <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0;">${threat.description}</p>
                                <div style="font-size: 0.9rem; color: rgba(255,255,255,0.5);">
                                    First seen: ${threat.first_seen}
                                </div>
                                <div style="margin-top: 1rem; display: flex; flex-wrap: wrap; gap: 0.5rem;">
                                    ${threat.indicators.map(ind => `<span class="ioc-tag">${ind}</span>`).join('')}
                                </div>
                            `;
                            
                            threatsGrid.appendChild(card);
                        });
                    } else {
                        threatsGrid.innerHTML = '<div class="loading">No threats data available</div>';
                    }
                    
                    // Load IOCs
                    const iocFeed = data.ioc_feed || { ips: [], domains: [], hashes: [] };
                    
                    const iocIps = document.getElementById('ioc-ips');
                    if (iocFeed.ips && iocFeed.ips.length > 0) {
                        iocIps.innerHTML = iocFeed.ips.map(ip => `<span class="ioc-tag">${ip}</span>`).join('');
                    } else {
                        iocIps.innerHTML = '<span class="ioc-tag">185.130.5.133</span><span class="ioc-tag">45.155.205.233</span><span class="ioc-tag">103.142.115.45</span>';
                    }
                    
                    const iocDomains = document.getElementById('ioc-domains');
                    if (iocFeed.domains && iocFeed.domains.length > 0) {
                        iocDomains.innerHTML = iocFeed.domains.map(domain => `<span class="ioc-tag">${domain}</span>`).join('');
                    } else {
                        iocDomains.innerHTML = '<span class="ioc-tag">malware-domain.com</span><span class="ioc-tag">phishing-site.net</span><span class="ioc-tag">botnet-control.org</span>';
                    }
                    
                    const iocHashes = document.getElementById('ioc-hashes');
                    if (iocFeed.hashes && iocFeed.hashes.length > 0) {
                        iocHashes.innerHTML = iocFeed.hashes.map(hash => `<span class="ioc-tag">${hash.substring(0, 16)}...</span>`).join('');
                    } else {
                        iocHashes.innerHTML = '<span class="ioc-tag">3f4b9a2c1d8e5f6a7b3c2d1e9f8a7b6c</span><span class="ioc-tag">5e8d4c3b2a1f9e8d7c6b5a4f3e2d1c0b</span>';
                    }
                    
                    // Load threat actors
                    const threatActors = document.getElementById('threat-actors');
                    if (data.threat_actors && data.threat_actors.length > 0) {
                        threatActors.innerHTML = '';
                        data.threat_actors.forEach(actor => {
                            const actorCard = document.createElement('div');
                            actorCard.className = 'actor-card';
                            
                            actorCard.innerHTML = `
                                <h3>${actor.name}</h3>
                                <div style="display: flex; justify-content: space-between; margin: 0.5rem 0;">
                                    <span>Country: ${actor.country}</span>
                                    <span style="color: ${actor.risk === 'High' ? '#ff375f' : '#ff9e00'}">${actor.risk}</span>
                                </div>
                                <div style="color: rgba(255,255,255,0.7);">
                                    Targets: ${actor.targets.join(', ')}
                                </div>
                            `;
                            
                            threatActors.appendChild(actorCard);
                        });
                    } else {
                        // Default threat actors if API fails
                        threatActors.innerHTML = `
                            <div class="actor-card"><h3>APT29</h3><div>Country: RU</div><div>Targets: Government, IT</div></div>
                            <div class="actor-card"><h3>Lazarus Group</h3><div>Country: KP</div><div>Targets: Finance, Crypto</div></div>
                            <div class="actor-card"><h3>FIN7</h3><div>Country: RU</div><div>Targets: Retail, Hospitality</div></div>
                        `;
                    }
                })
                .catch(error => {
                    console.error('Error loading threat intel:', error);
                    // Show fallback data
                    document.getElementById('threatsGrid').innerHTML = `
                        <div class="threat-card critical">
                            <h3>APT29 (Cozy Bear)</h3>
                            <p>Russian APT targeting government agencies</p>
                        </div>
                        <div class="threat-card high">
                            <h3>Lazarus Group</h3>
                            <p>North Korean cyber criminals targeting crypto</p>
                        </div>
                        <div class="threat-card high">
                            <h3>FIN7</h3>
                            <p>Financial fraud and ransomware group</p>
                        </div>
                    `;
                    
                    document.getElementById('ioc-ips').innerHTML = 
                        '<span class="ioc-tag">185.130.5.133</span><span class="ioc-tag">45.155.205.233</span><span class="ioc-tag">103.142.115.45</span>';
                    document.getElementById('ioc-domains').innerHTML = 
                        '<span class="ioc-tag">evil-domain.com</span><span class="ioc-tag">phishing.xyz</span><span class="ioc-tag">botnet.net</span>';
                    document.getElementById('ioc-hashes').innerHTML = 
                        '<span class="ioc-tag">3f4b9a2c1d8e5f6a...</span><span class="ioc-tag">5e8d4c3b2a1f9e8d...</span>';
                    document.getElementById('threat-actors').innerHTML = `
                        <div class="actor-card"><h3>APT29</h3><div>Country: RU</div></div>
                        <div class="actor-card"><h3>Lazarus</h3><div>Country: KP</div></div>
                        <div class="actor-card"><h3>FIN7</h3><div>Country: RU</div></div>
                    `;
                });
            
            // Schedule next update in 30 seconds
            setTimeout(loadThreatIntel, 30000);
        }
        
        // Start loading when page loads
        document.addEventListener('DOMContentLoaded', function() {
            console.log("DOM loaded, starting threat intel");
            loadThreatIntel();
        });
    </script>
</body>
</html>'''
FORENSICS_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Digital Forensics - CyberShield</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            background: #0a0a0f;
            color: white;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }
        
        .navbar {
            background: rgba(10, 10, 15, 0.95);
            padding: 1rem 2rem;
            border-bottom: 2px solid #00f3ff;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 1000;
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 15px;
        }
        
        .logo-icon {
            font-size: 2rem;
            background: linear-gradient(45deg, #00f3ff, #00ff41);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .nav-links {
            display: flex;
            gap: 1rem;
        }
        
        .nav-links a {
            color: rgba(255,255,255,0.7);
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 5px;
            transition: all 0.3s;
        }
        
        .nav-links a:hover {
            color: #00f3ff;
            background: rgba(0,243,255,0.1);
        }
        
        .nav-links a.active {
            color: #00f3ff;
            background: rgba(0,243,255,0.2);
            border-bottom: 2px solid #00f3ff;
        }
        
        .main-container {
            padding: 2rem;
            max-width: 1400px;
            margin: 0 auto;
        }
        
        h1 {
            color: #00f3ff;
            margin-bottom: 2rem;
            font-size: 2.5rem;
            text-shadow: 0 0 10px #00f3ff;
        }
        
        .forensics-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 2rem;
            margin-bottom: 2rem;
        }
        
        .card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 15px;
            padding: 1.5rem;
            border: 1px solid #00f3ff33;
            backdrop-filter: blur(10px);
        }
        
        .card-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid #00f3ff33;
        }
        
        .card-header h2 {
            color: #00f3ff;
            font-size: 1.5rem;
        }
        
        .timeline-box {
            background: #0a0a0f;
            border-radius: 10px;
            padding: 1rem;
            height: 400px;
            overflow-y: auto;
            border: 1px solid #00ff41;
        }
        
        .timeline-event {
            background: rgba(255,255,255,0.03);
            border-left: 4px solid #00f3ff;
            padding: 1rem;
            margin-bottom: 0.5rem;
            border-radius: 0 5px 5px 0;
        }
        
        .timeline-event.suspicious {
            border-left-color: #ff375f;
            background: rgba(255,55,95,0.1);
        }
        
        .event-time {
            color: #00ff41;
            font-family: monospace;
            font-size: 0.9rem;
        }
        
        .event-title {
            color: white;
            font-weight: bold;
            margin: 0.25rem 0;
        }
        
        .event-desc {
            color: rgba(255,255,255,0.7);
            font-size: 0.9rem;
        }
        
        .badge {
            display: inline-block;
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.8rem;
            margin-top: 0.5rem;
        }
        
        .badge-suspicious {
            background: rgba(255,55,95,0.2);
            color: #ff375f;
        }
        
        .hex-box {
            background: #0a0a0f;
            border-radius: 10px;
            padding: 1rem;
            height: 400px;
            overflow-y: auto;
            font-family: monospace;
            font-size: 0.9rem;
            border: 1px solid #00ff41;
        }
        
        .hex-line {
            color: #00ff41;
            padding: 0.25rem 0;
            border-bottom: 1px solid rgba(255,255,255,0.05);
        }
        
        .hex-line.malicious {
            background: rgba(255,55,95,0.2);
            color: #ff375f;
        }
        
        .artifact-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 1rem;
            margin-top: 2rem;
        }
        
        .artifact-card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 10px;
            padding: 1.5rem;
            text-align: center;
            cursor: pointer;
            border: 1px solid #00f3ff33;
            transition: all 0.3s;
        }
        
        .artifact-card:hover {
            border-color: #00f3ff;
            transform: translateY(-5px);
            box-shadow: 0 10px 20px rgba(0,243,255,0.2);
        }
        
        .artifact-icon {
            font-size: 3rem;
            margin-bottom: 0.5rem;
        }
        
        .btn {
            background: rgba(0,243,255,0.1);
            border: 1px solid #00f3ff;
            color: white;
            padding: 0.5rem 1rem;
            border-radius: 5px;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .btn:hover {
            background: #00f3ff;
            color: black;
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="logo">
            <div class="logo-icon">🛡️</div>
            <h1>CyberShield <span style="color: #00ff41;">FORENSICS</span></h1>
        </div>
        <div class="nav-links">
            <a href="/">Dashboard</a>
            <a href="/visualizations">Visualizations</a>
            <a href="/threat-intel">Threat Intel</a>
            <a href="/forensics" class="active">Forensics</a>
            <a href="/incident-response">IR</a>
        </div>
    </nav>

    <div class="main-container">
        <h1>🔍 Digital Forensics Lab</h1>
        
        <div class="forensics-grid">
            <!-- Timeline -->
            <div class="card">
                <div class="card-header">
                    <h2>🕵️ Timeline Reconstruction</h2>
                    <button class="btn" onclick="loadTimeline()">🔄 Refresh</button>
                </div>
                <div class="timeline-box" id="timelineBox">
                    <div class="timeline-event">
                        <div class="event-time">Loading timeline...</div>
                    </div>
                </div>
            </div>
            
            <!-- Memory Analysis -->
            <div class="card">
                <div class="card-header">
                    <h2>🧠 Memory Analysis</h2>
                    <button class="btn" onclick="analyzeMemory()">🔍 Analyze</button>
                </div>
                <div class="hex-box" id="hexBox">
                    <div class="hex-line">Loading memory analysis...</div>
                </div>
            </div>
        </div>
        
        <!-- Artifact Extraction -->
        <h2 style="color: #00f3ff; margin: 2rem 0 1rem 0;">📦 Artifact Extraction</h2>
        <div class="artifact-grid">
            <div class="artifact-card" onclick="extractArtifact('browser')">
                <div class="artifact-icon">🌐</div>
                <h3>Browser History</h3>
                <p style="color: rgba(255,255,255,0.7); font-size: 0.9rem;">Extract browsing artifacts</p>
            </div>
            <div class="artifact-card" onclick="extractArtifact('registry')">
                <div class="artifact-icon">📁</div>
                <h3>Registry</h3>
                <p style="color: rgba(255,255,255,0.7); font-size: 0.9rem;">Windows registry analysis</p>
            </div>
            <div class="artifact-card" onclick="extractArtifact('logs')">
                <div class="artifact-icon">📋</div>
                <h3>System Logs</h3>
                <p style="color: rgba(255,255,255,0.7); font-size: 0.9rem;">Event logs analysis</p>
            </div>
            <div class="artifact-card" onclick="extractArtifact('files')">
                <div class="artifact-icon">📄</div>
                <h3>File System</h3>
                <p style="color: rgba(255,255,255,0.7); font-size: 0.9rem;">File timeline analysis</p>
            </div>
        </div>
    </div>

    <script>
        // ========== TIMELINE FUNCTION ==========
        function loadTimeline() {
            const timelineBox = document.getElementById('timelineBox');
            
            const events = [
                { time: '10:32:45', title: 'Process Execution', desc: 'powershell.exe started with encoded command', suspicious: true },
                { time: '10:28:12', title: 'File Creation', desc: 'suspicious.dll created in Temp folder', suspicious: true },
                { time: '10:15:33', title: 'Network Connection', desc: 'Outbound connection to 185.130.5.133', suspicious: true },
                { time: '09:58:21', title: 'Registry Modification', desc: 'Run key modified for persistence', suspicious: true },
                { time: '09:42:07', title: 'User Login', desc: 'Successful login from admin', suspicious: false },
                { time: '09:23:54', title: 'File Access', desc: 'document.pdf accessed', suspicious: false }
            ];
            
            timelineBox.innerHTML = '';
            
            events.forEach(event => {
                const eventDiv = document.createElement('div');
                eventDiv.className = `timeline-event ${event.suspicious ? 'suspicious' : ''}`;
                
                eventDiv.innerHTML = `
                    <div class="event-time">${event.time}</div>
                    <div class="event-title">${event.title}</div>
                    <div class="event-desc">${event.desc}</div>
                    ${event.suspicious ? '<div class="badge badge-suspicious">🚨 Suspicious</div>' : ''}
                `;
                
                timelineBox.appendChild(eventDiv);
            });
        }
        
        // ========== MEMORY ANALYSIS ==========
        function analyzeMemory() {
            const hexBox = document.getElementById('hexBox');
            hexBox.innerHTML = '';
            
            for(let i = 0; i < 20; i++) {
                let line = '';
                for(let j = 0; j < 16; j++) {
                    line += Math.floor(Math.random()*256).toString(16).padStart(2,'0') + ' ';
                }
                
                const lineDiv = document.createElement('div');
                lineDiv.className = 'hex-line';
                
                if(i === 5 || i === 12) {
                    lineDiv.className = 'hex-line malicious';
                    lineDiv.innerHTML = line + ' ← MALICIOUS PATTERN';
                } else {
                    lineDiv.textContent = line;
                }
                
                hexBox.appendChild(lineDiv);
            }
        }
        
     <script>
    // ========== EXTRACT ARTIFACT ==========
    function extractArtifact(type) {
        let title = '';
        let results = [];
        
        if(type === 'browser') {
            title = '🌐 Browser History';
            results = ['✅ 245 URLs', '⚠️ 3 suspicious domains', '🚨 Malware search found'];
        } else if(type === 'registry') {
            title = '📁 Registry';
            results = ['✅ 1254 keys', '⚠️ 5 autorun entries', '🚨 Persistence detected'];
        } else if(type === 'logs') {
            title = '📋 System Logs';
            results = ['✅ 3456 events', '⚠️ 23 failed logins', '🚨 Privilege escalation'];
        } else if(type === 'files') {
            title = '📄 File System';
            results = ['✅ 12543 files', '⚠️ 8 suspicious', '🚨 Ransomware patterns'];
        }
        
        alert(title + '\n\n' + results.join('\n'));
    }
    
    // Make sure buttons work
    document.querySelectorAll('.artifact-card').forEach(card => {
        card.onclick = function() {
            const type = this.getAttribute('onclick').match(/'([^']+)'/)[1];
            extractArtifact(type);
        };
    });
</script>
</body>
</html>'''
INCIDENT_RESPONSE_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Incident Response - CyberShield</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            background: #0a0a0f;
            color: white;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }
        
        .navbar {
            background: rgba(10, 10, 15, 0.95);
            padding: 1rem 2rem;
            border-bottom: 2px solid #00f3ff;
            display: flex;
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 1000;
            backdrop-filter: blur(10px);
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 15px;
        }
        
        .logo-icon {
            font-size: 2rem;
            background: linear-gradient(45deg, #00f3ff, #00ff41);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .nav-links {
            display: flex;
            gap: 1rem;
        }
        
        .nav-links a {
            color: rgba(255,255,255,0.7);
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 5px;
            transition: all 0.3s;
        }
        
        .nav-links a:hover {
            color: #00f3ff;
            background: rgba(0,243,255,0.1);
        }
        
        .nav-links a.active {
            color: #00f3ff;
            background: rgba(0,243,255,0.2);
            border-bottom: 2px solid #00f3ff;
        }
        
        .main-container {
            padding: 2rem;
            max-width: 1400px;
            margin: 0 auto;
        }
        
        h1 {
            color: #00f3ff;
            margin-bottom: 2rem;
            font-size: 2.5rem;
            text-shadow: 0 0 10px #00f3ff;
        }
        
        .ir-container {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 2rem;
            margin-top: 2rem;
        }
        
        .playbook-card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 15px;
            padding: 1.5rem;
            border: 1px solid #00f3ff33;
            backdrop-filter: blur(10px);
            transition: all 0.3s;
        }
        
        .playbook-card:hover {
            border-color: #00f3ff;
            box-shadow: 0 0 30px rgba(0,243,255,0.3);
            transform: translateY(-5px);
        }
        
        .playbook-card.ransomware { border-left: 5px solid #f72585; }
        .playbook-card.ddos { border-left: 5px solid #4cc9f0; }
        .playbook-card.breach { border-left: 5px solid #ff9e00; }
        
        .playbook-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }
        
        .playbook-title {
            color: #00f3ff;
            font-size: 1.5rem;
            font-weight: bold;
        }
        
        .severity-badge {
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.8rem;
            font-weight: bold;
        }
        
        .severity-critical { background: rgba(247,37,133,0.2); color: #f72585; }
        .severity-high { background: rgba(255,158,0,0.2); color: #ff9e00; }
        .severity-medium { background: rgba(76,201,240,0.2); color: #4cc9f0; }
        
        .btn-activate {
            background: rgba(0,243,255,0.1);
            border: 1px solid #00f3ff;
            color: white;
            padding: 0.75rem 1.5rem;
            border-radius: 8px;
            cursor: pointer;
            font-size: 1rem;
            margin-top: 1rem;
            width: 100%;
            transition: all 0.3s;
        }
        
        .btn-activate:hover {
            background: #00f3ff;
            color: black;
            transform: scale(1.05);
        }
        
        .timeline-card {
            background: rgba(20, 20, 30, 0.8);
            border-radius: 15px;
            padding: 1.5rem;
            border: 1px solid #00f3ff33;
            backdrop-filter: blur(10px);
        }
        
        .timeline-title {
            color: #00f3ff;
            font-size: 1.5rem;
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid #00f3ff33;
        }
        
        .timeline-steps {
            margin-top: 1rem;
        }
        
        .step {
            background: rgba(255,255,255,0.03);
            border-left: 4px solid #00f3ff;
            padding: 1rem;
            margin-bottom: 1rem;
            border-radius: 0 8px 8px 0;
            transition: all 0.3s;
        }
        
        .step.completed {
            border-left-color: #00ff41;
            background: rgba(0,255,65,0.05);
        }
        
        .step.pending {
            border-left-color: #ff9e00;
            background: rgba(255,158,0,0.05);
        }
        
        .step-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 0.5rem;
        }
        
        .step-number {
            color: #00f3ff;
            font-weight: bold;
        }
        
        .step-status {
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.8rem;
        }
        
        .status-completed {
            background: rgba(0,255,65,0.2);
            color: #00ff41;
        }
        
        .status-pending {
            background: rgba(255,158,0,0.2);
            color: #ff9e00;
        }
        
        .step-description {
            color: rgba(255,255,255,0.7);
            font-size: 0.95rem;
        }
        
        .step-time {
            color: rgba(255,255,255,0.5);
            font-size: 0.8rem;
            margin-top: 0.5rem;
        }
        
        @media (max-width: 768px) {
            .ir-container {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="logo">
            <div class="logo-icon">🛡️</div>
            <h1>CyberShield <span style="color: #00ff41;">IR CENTER</span></h1>
        </div>
        <div class="nav-links">
            <a href="/">Dashboard</a>
            <a href="/visualizations">Visualizations</a>
            <a href="/threat-intel">Threat Intel</a>
            <a href="/forensics">Forensics</a>
            <a href="/incident-response" class="active">IR</a>
            <a href="/threat-hunting">Hunting</a>
        </div>
    </nav>

    <div class="main-container">
        <h1>🚨 Incident Response Center</h1>
        
        <div class="ir-container">
            <!-- Left side - Playbooks -->
            <div>
                <h2 style="color: #00f3ff; margin-bottom: 1rem;">📋 Response Playbooks</h2>
                
                <!-- Ransomware -->
                <div class="playbook-card ransomware" style="margin-bottom: 1rem;">
                    <div class="playbook-header">
                        <span class="playbook-title">💀 Ransomware Attack</span>
                        <span class="severity-badge severity-critical">CRITICAL</span>
                    </div>
                    <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0;">File-encrypting malware that demands payment</p>
                    <button class="btn-activate" onclick="activatePlaybook('ransomware')">⚡ ACTIVATE PLAYBOOK</button>
                </div>
                
                <!-- DDoS -->
                <div class="playbook-card ddos" style="margin-bottom: 1rem;">
                    <div class="playbook-header">
                        <span class="playbook-title">🌊 DDoS Attack</span>
                        <span class="severity-badge severity-high">HIGH</span>
                    </div>
                    <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0;">Distributed denial of service overwhelming systems</p>
                    <button class="btn-activate" onclick="activatePlaybook('ddos')">⚡ ACTIVATE PLAYBOOK</button>
                </div>
                
                <!-- Data Breach -->
                <div class="playbook-card breach">
                    <div class="playbook-header">
                        <span class="playbook-title">🔓 Data Breach</span>
                        <span class="severity-badge severity-high">HIGH</span>
                    </div>
                    <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0;">Unauthorized access to sensitive information</p>
                    <button class="btn-activate" onclick="activatePlaybook('breach')">⚡ ACTIVATE PLAYBOOK</button>
                </div>
            </div>
            
            <!-- Right side - Timeline -->
            <div>
                <div class="timeline-card">
                    <div class="timeline-title">⏱️ Response Timeline</div>
                    <div class="timeline-steps" id="timelineSteps">
                        <p style="color: rgba(255,255,255,0.5); text-align: center; padding: 2rem;">
                            Select a playbook to begin...
                        </p>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        const playbooks = {
            'ransomware': {
                name: 'Ransomware',
                steps: [
                    { step: 1, title: 'Isolate Affected Systems', description: 'Disconnect infected machines from network', time: '0-15 min' },
                    { step: 2, title: 'Identify Ransomware Variant', description: 'Analyze ransom note and encrypted files', time: '15-30 min' },
                    { step: 3, title: 'Activate Backup Recovery', description: 'Begin restoring from secure backups', time: '30-60 min' },
                    { step: 4, title: 'Notify Stakeholders', description: 'Inform management and legal team', time: '60-90 min' },
                    { step: 5, title: 'Forensic Analysis', description: 'Collect evidence for investigation', time: '90-120 min' }
                ]
            },
            'ddos': {
                name: 'DDoS',
                steps: [
                    { step: 1, title: 'Activate DDoS Mitigation', description: 'Enable cloud-based DDoS protection', time: '0-5 min' },
                    { step: 2, title: 'Traffic Analysis', description: 'Identify attack vectors and sources', time: '5-15 min' },
                    { step: 3, title: 'ISP Coordination', description: 'Contact ISP for traffic filtering', time: '15-30 min' },
                    { step: 4, title: 'Resource Scaling', description: 'Scale up infrastructure resources', time: '30-45 min' },
                    { step: 5, title: 'Attack Documentation', description: 'Document attack for post-incident review', time: '45-60 min' }
                ]
            },
            'breach': {
                name: 'Data Breach',
                steps: [
                    { step: 1, title: 'Contain Breach', description: 'Isolate compromised systems', time: '0-15 min' },
                    { step: 2, title: 'Assess Scope', description: 'Determine what data was accessed', time: '15-30 min' },
                    { step: 3, title: 'Legal Notification', description: 'Begin compliance notifications', time: '30-60 min' },
                    { step: 4, title: 'Credential Reset', description: 'Reset all compromised credentials', time: '60-90 min' },
                    { step: 5, title: 'Security Hardening', description: 'Implement additional security controls', time: '90-120 min' }
                ]
            }
        };
        
        let currentPlaybook = null;
        let currentStep = 0;
        let stepInterval;
        
        function activatePlaybook(type) {
            // Clear any existing interval
            if(stepInterval) {
                clearInterval(stepInterval);
            }
            
            currentPlaybook = playbooks[type];
            currentStep = 0;
            
            // Show alert
            alert(`🚨 ${currentPlaybook.name} PLAYBOOK ACTIVATED!\n\nFollow the response timeline.`);
            
            // Render initial steps
            renderSteps();
            
            // Auto-advance steps every 5 seconds
            stepInterval = setInterval(() => {
                if(currentStep < currentPlaybook.steps.length - 1) {
                    currentStep++;
                    renderSteps();
                } else {
                    clearInterval(stepInterval);
                    alert('✅ Playbook completed! All steps finished.');
                }
            }, 5000);
        }
        
        function renderSteps() {
            const timelineSteps = document.getElementById('timelineSteps');
            timelineSteps.innerHTML = '';
            
            currentPlaybook.steps.forEach((step, index) => {
                const stepDiv = document.createElement('div');
                
                if(index < currentStep) {
                    stepDiv.className = 'step completed';
                } else if(index === currentStep) {
                    stepDiv.className = 'step pending';
                } else {
                    stepDiv.className = 'step';
                }
                
                const status = index < currentStep ? 'COMPLETED' : 
                              index === currentStep ? 'IN PROGRESS' : 'PENDING';
                
                const statusClass = index < currentStep ? 'status-completed' : 
                                   index === currentStep ? 'status-pending' : '';
                
                stepDiv.innerHTML = `
                    <div class="step-header">
                        <span class="step-number">Step ${step.step}: ${step.title}</span>
                        <span class="step-status ${statusClass}">${status}</span>
                    </div>
                    <div class="step-description">${step.description}</div>
                    <div class="step-time">⏱️ Est. time: ${step.time}</div>
                `;
                
                timelineSteps.appendChild(stepDiv);
            });
        }
    </script>
</body>
</html>'''

THREAT_HUNTING_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Threat Hunting - CyberShield</title>
    <style>
        .threat-hunting-dashboard {
            margin-top: 2rem;
        }
        
        .hypothesis-builder {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 1.5rem;
            margin-bottom: 2rem;
        }
        
        #hypothesis {
            width: 100%;
            height: 100px;
            background: rgba(0, 0, 0, 0.3);
            border: 1px solid rgba(0, 243, 255, 0.3);
            border-radius: 5px;
            color: white;
            padding: 1rem;
            font-family: monospace;
            margin: 1rem 0;
            resize: vertical;
        }
        
        .hunting-results {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 2rem;
        }
        
        .sigma-rules, .yara-rules {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 1.5rem;
        }
        
        .rule-list {
            margin-top: 1rem;
            max-height: 400px;
            overflow-y: auto;
        }
        
        .rule-item {
            background: rgba(255, 255, 255, 0.03);
            border-radius: 5px;
            padding: 1rem;
            margin-bottom: 0.5rem;
            border-left: 3px solid #4cc9f0;
        }
        
        .rule-item.matched {
            border-left-color: #00ff41;
            background: rgba(0, 255, 65, 0.05);
        }
        
        .rule-item.suspicious {
            border-left-color: #ff9e00;
            background: rgba(255, 158, 0, 0.05);
        }
        
        .query-results {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 1.5rem;
            margin-top: 2rem;
        }
        
        .result-item {
            background: rgba(0, 0, 0, 0.3);
            border-radius: 5px;
            padding: 1rem;
            margin-bottom: 0.5rem;
            font-family: monospace;
            font-size: 0.9rem;
            color: #00ff41;
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="nav-container">
            <div class="logo">
                <div class="logo-icon">🛡️</div>
                <h1>CyberShield <span style="color: var(--matrix-green);">HUNTING</span></h1>
            </div>
            <div class="nav-links">
                <a href="/" class="nav-link">Dashboard</a>
                <a href="/visualizations" class="nav-link">Visualizations</a>
                <a href="/threat-intel" class="nav-link">Threat Intel</a>
                <a href="/forensics" class="nav-link">Forensics</a>
                <a href="/threat-hunting" class="nav-link active">Hunting</a>
            </div>
        </div>
    </nav>

    <div class="main-container">
        <h1 style="color: var(--cyber-blue); margin-bottom: 2rem;">Threat Hunting Platform</h1>
        
        <div class="threat-hunting-dashboard">
            <div class="hypothesis-builder">
                <h2>🔬 Hypothesis Builder</h2>
                <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0;">Enter your threat hypothesis to search for indicators:</p>
                <textarea id="hypothesis" placeholder="Example: Look for processes creating suspicious registry entries related to persistence..."></textarea>
                <button class="viz-control-btn" onclick="runHuntingQuery()" style="width: 200px;">🔍 Run Hunt Query</button>
            </div>
            
            <div class="hunting-results">
                <div class="sigma-rules">
                    <h3>Sigma Rules</h3>
                    <div class="rule-list" id="sigma-rules-list">
                        <!-- Sigma rules will be loaded here -->
                    </div>
                </div>
                
                <div class="yara-rules">
                    <h3>YARA Rules</h3>
                    <div class="rule-list" id="yara-rules-list">
                        <!-- YARA rules will be loaded here -->
                    </div>
                </div>
            </div>
            
            <div class="query-results">
                <h3>Query Results</h3>
                <div id="hunting-results">
                    <!-- Results will be displayed here -->
                </div>
            </div>
        </div>
    </div>

    <script>
        const sigmaRules = [
            { id: 'sigma-001', title: 'Suspicious PowerShell Execution', description: 'Detects PowerShell with hidden window and encoded command', status: 'matched' },
            { id: 'sigma-002', title: 'Registry Persistence Mechanism', description: 'Detects suspicious registry autorun keys', status: 'suspicious' },
            { id: 'sigma-003', title: 'Lateral Movement via WMI', description: 'Detects WMI used for lateral movement', status: 'normal' },
            { id: 'sigma-004', title: 'Scheduled Task Creation', description: 'Detects suspicious scheduled task creation', status: 'matched' },
            { id: 'sigma-005', title: 'Process Hollowing', description: 'Detects process hollowing techniques', status: 'normal' }
        ];
        
        const yaraRules = [
            { id: 'yara-001', title: 'Meterpreter Payload', description: 'Detects Meterpreter shellcode patterns', status: 'matched' },
            { id: 'yara-002', title: 'Cobalt Strike Beacon', description: 'Detects Cobalt Strike beacon configuration', status: 'suspicious' },
            { id: 'yara-003', title: 'Ransomware Encryption', description: 'Detects ransomware encryption routines', status: 'normal' },
            { id: 'yara-004', title: 'Credential Dumping', description: 'Detects credential dumping tools', status: 'matched' },
            { id: 'yara-005', title: 'Web Shell Detection', description: 'Detects common web shell patterns', status: 'normal' }
        ];
        
        function loadRules() {
            const sigmaList = document.getElementById('sigma-rules-list');
            sigmaList.innerHTML = '';
            
            sigmaRules.forEach(rule => {
                const ruleDiv = document.createElement('div');
                ruleDiv.className = `rule-item ${rule.status}`;
                
                ruleDiv.innerHTML = `
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <strong>${rule.title}</strong>
                        <span style="font-size: 0.8rem; color: rgba(255,255,255,0.5);">${rule.id}</span>
                    </div>
                    <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0 0 0; font-size: 0.9rem;">${rule.description}</p>
                `;
                
                sigmaList.appendChild(ruleDiv);
            });
            
            const yaraList = document.getElementById('yara-rules-list');
            yaraList.innerHTML = '';
            
            yaraRules.forEach(rule => {
                const ruleDiv = document.createElement('div');
                ruleDiv.className = `rule-item ${rule.status}`;
                
                ruleDiv.innerHTML = `
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <strong>${rule.title}</strong>
                        <span style="font-size: 0.8rem; color: rgba(255,255,255,0.5);">${rule.id}</span>
                    </div>
                    <p style="color: rgba(255,255,255,0.7); margin: 0.5rem 0 0 0; font-size: 0.9rem;">${rule.description}</p>
                `;
                
                yaraList.appendChild(ruleDiv);
            });
        }
        
        function runHuntingQuery() {
            const hypothesis = document.getElementById('hypothesis').value;
            const resultsDiv = document.getElementById('hunting-results');
            
            if (!hypothesis.trim()) {
                alert('Please enter a threat hypothesis');
                return;
            }
            
            resultsDiv.innerHTML = '<div class="result-item">Running hypothesis: ' + hypothesis + '</div>';
            
            // Simulate query execution
            setTimeout(() => {
                resultsDiv.innerHTML += '<div class="result-item" style="color: #00ff41;">✓ Querying ElasticSearch indices...</div>';
            }, 500);
            
            setTimeout(() => {
                resultsDiv.innerHTML += '<div class="result-item" style="color: #00ff41;">✓ Scanning 1,245,789 events...</div>';
            }, 1000);
            
            setTimeout(() => {
                resultsDiv.innerHTML += '<div class="result-item" style="color: #ff9e00;">⚠ Found 23 suspicious events matching hypothesis</div>';
            }, 1500);
            
            setTimeout(() => {
                resultsDiv.innerHTML += '<div class="result-item" style="color: #00f3ff;">🔍 Correlating with threat intelligence...</div>';
            }, 2000);
            
            setTimeout(() => {
                resultsDiv.innerHTML += '<div class="result-item" style="color: #00ff41;">✅ Hypothesis confirmed: Potential APT activity detected</div>';
                resultsDiv.innerHTML += '<div class="result-item" style="color: #f72585;">🚨 RECOMMENDATION: Isolate systems and begin forensic analysis</div>';
            }, 2500);
            
            // Scroll to results
            setTimeout(() => {
                resultsDiv.scrollIntoView({ behavior: 'smooth' });
            }, 3000);
        }
        
        window.addEventListener('DOMContentLoaded', loadRules);
    </script>
</body>
</html>'''

SETTINGS_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Settings - CyberShield</title>
    <style>
        .settings-container {
            margin-top: 2rem;
        }
        
        .settings-tabs {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 2rem;
            flex-wrap: wrap;
        }
        
        .tab-btn {
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.1);
            color: rgba(255, 255, 255, 0.7);
            padding: 0.75rem 1.5rem;
            border-radius: 5px;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .tab-btn:hover {
            background: rgba(255, 255, 255, 0.1);
        }
        
        .tab-btn.active {
            background: rgba(0, 243, 255, 0.2);
            border-color: rgba(0, 243, 255, 0.4);
            color: #00f3ff;
        }
        
        .tab-content {
            display: none;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 1.5rem;
        }
        
        .tab-content.active {
            display: block;
        }
        
        .settings-group {
            margin-bottom: 2rem;
        }
        
        .setting-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1rem;
            background: rgba(255, 255, 255, 0.03);
            border-radius: 5px;
            margin-bottom: 0.5rem;
        }
        
        .setting-info h4 {
            margin: 0 0 0.25rem 0;
        }
        
        .setting-info p {
            margin: 0;
            color: rgba(255,255,255,0.5);
            font-size: 0.9rem;
        }
        
        .switch {
            position: relative;
            display: inline-block;
            width: 60px;
            height: 34px;
        }
        
        .switch input {
            opacity: 0;
            width: 0;
            height: 0;
        }
        
        .slider {
            position: absolute;
            cursor: pointer;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background-color: rgba(255, 255, 255, 0.1);
            transition: .4s;
            border-radius: 34px;
        }
        
        .slider:before {
            position: absolute;
            content: "";
            height: 26px;
            width: 26px;
            left: 4px;
            bottom: 4px;
            background-color: white;
            transition: .4s;
            border-radius: 50%;
        }
        
        input:checked + .slider {
            background-color: #00f3ff;
        }
        
        input:checked + .slider:before {
            transform: translateX(26px);
        }
        
        select, input[type="text"], input[type="number"] {
            background: rgba(0, 0, 0, 0.3);
            border: 1px solid rgba(255, 255, 255, 0.1);
            color: white;
            padding: 0.5rem;
            border-radius: 5px;
            min-width: 200px;
        }
        
        .api-key {
            background: rgba(0, 0, 0, 0.5);
            padding: 0.5rem;
            border-radius: 5px;
            font-family: monospace;
            margin-top: 0.5rem;
            word-break: break-all;
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="nav-container">
            <div class="logo">
                <div class="logo-icon">🛡️</div>
                <h1>CyberShield <span style="color: var(--matrix-green);">SETTINGS</span></h1>
            </div>
            <div class="nav-links">
                <a href="/" class="nav-link">Dashboard</a>
                <a href="/visualizations" class="nav-link">Visualizations</a>
                <a href="/threat-intel" class="nav-link">Threat Intel</a>
                <a href="/forensics" class="nav-link">Forensics</a>
                <a href="/settings" class="nav-link active">Settings</a>
            </div>
        </div>
    </nav>

    <div class="main-container">
        <h1 style="color: var(--cyber-blue); margin-bottom: 2rem;">System Configuration</h1>
        
        <div class="settings-container">
            <div class="settings-tabs">
                <button class="tab-btn active" onclick="showTab('general')">General</button>
                <button class="tab-btn" onclick="showTab('alerts')">Alerts</button>
                <button class="tab-btn" onclick="showTab('integrations')">Integrations</button>
                <button class="tab-btn" onclick="showTab('rules')">Detection Rules</button>
                <button class="tab-btn" onclick="showTab('api')">API</button>
                <button class="tab-btn" onclick="showTab('backup')">Backup</button>
            </div>
            
            <div id="general-tab" class="tab-content active">
                <div class="settings-group">
                    <h3>System Settings</h3>
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Auto-start Detection</h4>
                            <p>Start threat detection automatically on system boot</p>
                        </div>
                        <label class="switch">
                            <input type="checkbox" checked>
                            <span class="slider"></span>
                        </label>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Data Retention Period</h4>
                            <p>How long to keep logs and packet captures</p>
                        </div>
                        <select>
                            <option>30 days</option>
                            <option>60 days</option>
                            <option>90 days</option>
                            <option>1 year</option>
                        </select>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Maximum Log Size</h4>
                            <p>Maximum size for log files before rotation</p>
                        </div>
                        <input type="number" value="100" min="10" max="1000"> MB
                    </div>
                </div>
            </div>
            
            <div id="alerts-tab" class="tab-content">
                <div class="settings-group">
                    <h3>Alert Configuration</h3>
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Email Notifications</h4>
                            <p>Send email alerts for critical threats</p>
                        </div>
                        <label class="switch">
                            <input type="checkbox" checked>
                            <span class="slider"></span>
                        </label>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Alert Threshold</h4>
                            <p>Minimum threat score to trigger alerts</p>
                        </div>
                        <input type="number" value="0.7" step="0.1" min="0" max="1"> (0.0 - 1.0)
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Notification Frequency</h4>
                            <p>How often to send notification digests</p>
                        </div>
                        <select>
                            <option>Immediately</option>
                            <option>Every 15 minutes</option>
                            <option>Hourly</option>
                            <option>Daily</option>
                        </select>
                    </div>
                </div>
            </div>
            
            <div id="integrations-tab" class="tab-content">
                <div class="settings-group">
                    <h3>Third-party Integrations</h3>
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>SIEM Integration</h4>
                            <p>Forward alerts to external SIEM systems</p>
                        </div>
                        <label class="switch">
                            <input type="checkbox">
                            <span class="slider"></span>
                        </label>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>VirusTotal API</h4>
                            <p>Check file hashes against VirusTotal</p>
                        </div>
                        <label class="switch">
                            <input type="checkbox" checked>
                            <span class="slider"></span>
                        </label>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Slack Webhook</h4>
                            <p>Send alerts to Slack channels</p>
                        </div>
                        <input type="text" placeholder="https://hooks.slack.com/...">
                    </div>
                </div>
            </div>
            
            <div id="api-tab" class="tab-content">
                <div class="settings-group">
                    <h3>API Configuration</h3>
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>API Enabled</h4>
                            <p>Enable REST API for external access</p>
                        </div>
                        <label class="switch">
                            <input type="checkbox" checked>
                            <span class="slider"></span>
                        </label>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>API Port</h4>
                            <p>Port for API server</p>
                        </div>
                        <input type="number" value="5000">
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>API Key</h4>
                            <p>Current API key for authentication</p>
                        </div>
                        <div>
                            <div class="api-key">sk_live_cyber_${Math.random().toString(36).substr(2, 32)}</div>
                            <button class="viz-control-btn" style="margin-top: 0.5rem;">Regenerate Key</button>
                        </div>
                    </div>
                </div>
            </div>
            
            <div id="backup-tab" class="tab-content">
                <div class="settings-group">
                    <h3>Backup & Restore</h3>
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Auto Backup</h4>
                            <p>Automatically backup configuration daily</p>
                        </div>
                        <label class="switch">
                            <input type="checkbox" checked>
                            <span class="slider"></span>
                        </label>
                    </div>
                    
                    <div class="setting-item">
                        <div class="setting-info">
                            <h4>Backup Location</h4>
                            <p>Directory for backup files</p>
                        </div>
                        <input type="text" value="/var/backups/cybershield">
                    </div>
                    
                    <div style="display: flex; gap: 1rem; margin-top: 2rem;">
                        <button class="viz-control-btn" onclick="backupConfig()">💾 Backup Now</button>
                        <button class="viz-control-btn" onclick="restoreConfig()">🔄 Restore</button>
                        <button class="viz-control-btn" style="background: rgba(247, 37, 133, 0.2); border-color: #f72585;" onclick="resetConfig()">🔄 Reset to Defaults</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        function showTab(tabName) {
            // Hide all tabs
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            
            // Remove active class from all buttons
            document.querySelectorAll('.tab-btn').forEach(btn => {
                btn.classList.remove('active');
            });
            
            // Show selected tab
            document.getElementById(tabName + '-tab').classList.add('active');
            
            // Activate selected button
            event.target.classList.add('active');
        }
        
        function backupConfig() {
            alert('Configuration backup started...');
            setTimeout(() => {
                alert('✅ Backup completed successfully!');
            }, 1000);
        }
        
        function restoreConfig() {
            if (confirm('Are you sure you want to restore from backup? This will overwrite current settings.')) {
                alert('Restoring configuration...');
            }
        }
        
        function resetConfig() {
            if (confirm('⚠️ WARNING: This will reset all settings to defaults. Are you sure?')) {
                alert('Resetting configuration... Page will reload.');
                setTimeout(() => {
                    location.reload();
                }, 1500);
            }
        }
    </script>
</body>
</html>'''

# ==================== ENHANCED FLASK ROUTES ====================

@app.route('/')
def index():
    return MAIN_HTML

@app.route('/visualizations')
def visualizations():
    return VISUALIZATIONS_HTML

@app.route('/threat-intel')
def threat_intelligence():
    return THREAT_INTEL_HTML

@app.route('/forensics')
def forensics():
    return FORENSICS_HTML

@app.route('/incident-response')
def incident_response():
    return INCIDENT_RESPONSE_HTML

@app.route('/threat-hunting')
def threat_hunting():
    return THREAT_HUNTING_HTML

@app.route('/settings')
def settings():
    return SETTINGS_HTML

@app.route('/dashboard_data')
def dashboard_data():
    metrics = perf_monitor.get_system_metrics()
    packets = list(SIM_QUEUE)[-100:]
    alerts = list(ALERTS_QUEUE)[-10:]
    
    traffic_stats = {
        "tcp": len([p for p in packets if p.get("protocol") == "TCP"]),
        "udp": len([p for p in packets if p.get("protocol") == "UDP"]),
        "icmp": len([p for p in packets if p.get("protocol") == "ICMP"]),
        "http": len([p for p in packets if p.get("dst_port") == 80]),
        "https": len([p for p in packets if p.get("dst_port") == 443]),
        "ssh": len([p for p in packets if p.get("dst_port") == 22])
    }
    
    high_risk = len([p for p in packets if p.get("score", 0) > 0.8])
    medium_risk = len([p for p in packets if 0.6 < p.get("score", 0) <= 0.8])
    low_risk = len([p for p in packets if 0.4 < p.get("score", 0) <= 0.6])
    normal = len(packets) - (high_risk + medium_risk + low_risk)
    
    anomaly_scores = [p["score"] for p in packets[-30:]]
    
    performance = {
        "avg_response_time": random.uniform(5, 25),
        "packets_per_second": len(packets) // 2,
        "false_positive_rate": round(random.uniform(0.5, 3.5), 1),
        "detection_rate": round(100 - random.uniform(0.1, 5), 1)
    }
    
    return jsonify({
        "accuracy": accuracy,
        "system_metrics": metrics,
        "alerts": alerts,
        "traffic_stats": traffic_stats,
        "risk_breakdown": {
            "high": high_risk,
            "medium": medium_risk,
            "low": low_risk,
            "normal": normal
        },
        "anomaly_scores": anomaly_scores,
        "performance": performance
    })

@app.route('/api/v1/threat-intel')
def api_threat_intel():
    return jsonify({
        "recent_threats": threat_intel.get_recent_threats(),
        "ioc_feed": threat_intel.get_ioc_feed(),
        "vulnerabilities": threat_intel.get_vulnerability_feed(),
        "threat_actors": threat_intel.get_threat_actors()
    })

@app.route('/api/v1/forensics/timeline')
def forensics_timeline():
    # Generate simulated forensic timeline
    events = []
    now = datetime.now()
    
    for i in range(20):
        event_time = now - timedelta(minutes=random.randint(1, 120))
        event_types = ['File Creation', 'Process Execution', 'Registry Modification', 'Network Connection', 'User Login']
        event_type = random.choice(event_types)
        
        suspicious = random.random() < 0.3
        
        events.append({
            "timestamp": event_time.strftime("%H:%M:%S"),
            "type": event_type,
            "description": f"{event_type} by process {random.choice(['svchost.exe', 'powershell.exe', 'chrome.exe', 'explorer.exe'])}",
            "suspicious": suspicious
        })
    
    return jsonify({"timeline": sorted(events, key=lambda x: x['timestamp'], reverse=True)})

@app.route('/api/v1/threats/timeline')
def threats_timeline():
    hours = 24
    timeline_data = []
    for i in range(hours):
        hour_ago = datetime.now() - timedelta(hours=i)
        threats = random.randint(0, 20)  # Simulated threat count
        timeline_data.append({
            "hour": hour_ago.strftime("%H:00"),
            "threats": threats,
            "severity": "high" if threats > 15 else "medium" if threats > 8 else "low"
        })
    return jsonify({"timeline": timeline_data[::-1]})

@app.route('/api/v1/network/topology')
def network_topology():
    nodes = []
    edges = []
    
    # Generate simulated nodes
    for i in range(20):
        node_type = random.choice(["internal", "external", "server", "firewall"])
        ip = f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}" if node_type == "internal" else f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
        
        nodes.append({
            "id": ip,
            "label": f"{node_type.capitalize()} {i}",
            "group": node_type,
            "value": random.randint(1, 10)
        })
    
    # Generate simulated edges
    for i in range(30):
        from_node = random.choice(nodes)["id"]
        to_node = random.choice(nodes)["id"]
        if from_node != to_node:
            edges.append({
                "from": from_node,
                "to": to_node,
                "value": random.randint(1, 5),
                "title": f"Traffic: {random.randint(100, 10000)} packets"
            })
    
    return jsonify({"nodes": nodes, "edges": edges})

@app.route('/api/v1/analytics/predictive')
def predictive_analytics():
    recent_threats = random.randint(0, 20)
    
    prediction = {
        "next_hour_prediction": min(100, max(0, recent_threats * random.uniform(1.2, 1.8))),
        "confidence": 0.85 - (recent_threats * 0.05),
        "trend": "increasing" if recent_threats > 10 else "stable",
        "recommended_actions": [
            "Increase monitoring sensitivity",
            "Review firewall rules",
            "Check for zero-day exploits"
        ] if recent_threats > 8 else ["Continue normal operations"]
    }
    
    return jsonify(prediction)

@app.route('/generate_report')
def generate_report():
    report = ReportGenerator.generate_security_report()
    return jsonify(report)

@app.route('/quick_report')
def quick_report():
    packets = list(SIM_QUEUE)[-50:]
    high_risk = len([p for p in packets if p.get("score", 0) > 0.8])
    return jsonify({
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "total_packets": len(packets),
        "high_risk_count": high_risk,
        "threat_level": "High" if high_risk > 10 else "Medium" if high_risk > 5 else "Low",
        "system_health": perf_monitor.get_performance_report()["system_health"],
        "total_alerts": len(ALERTS_QUEUE)
    })

@app.route('/download_report')
def download_report():
    report = ReportGenerator.generate_security_report()
    pdf_content = f"""
CyberShield IDS Security Report
================================
Report ID: {report['report_id']}
Generated: {report['timestamp']}

Executive Summary
-----------------
Total Packets Analyzed: {report['executive_summary']['total_packets_analyzed']}
Suspicious Activity: {report['executive_summary']['suspicious_activity']}
Threat Level: {report['executive_summary']['threat_level']}
System Health: {report['executive_summary']['system_health']}

Detailed Analysis
-----------------
Total Attacks: {report['detailed_analysis']['attack_statistics']['total_attacks']}
Attack Trend: {report['detailed_analysis']['attack_statistics']['attack_trend']}

System Performance
------------------
CPU Average: {report['performance_metrics']['cpu_average']}%
Memory Average: {report['performance_metrics']['memory_average']}%
Anomaly Count: {report['performance_metrics']['anomaly_count']}

Recommendations
---------------
{chr(10).join(report['recommendations'])}

--- End of Report ---
"""
    return send_file(
        BytesIO(pdf_content.encode()),
        mimetype='text/plain',
        as_attachment=True,
        download_name=f"CyberShield-Report-{report['report_id']}.txt"
    )

@app.route('/export_data')
def export_data():
    data = {
        "export_timestamp": datetime.now().isoformat(),
        "system_metrics": perf_monitor.get_system_metrics(),
        "recent_packets": list(SIM_QUEUE)[-100:],
        "alerts": list(ALERTS_QUEUE),
        "attack_stats": wireshark_sim.get_attack_stats(),
        "ml_model": {"accuracy": accuracy, "feature_importance": feature_importance},
        "performance_report": perf_monitor.get_performance_report()
    }
    return jsonify(data)

@app.route('/emergency_stop', methods=['POST'])
def emergency_stop():
    global SIM_RUNNING
    SIM_RUNNING = False
    return jsonify({"status": "stopped", "message": "All detection stopped. System in safe mode."})

@app.route('/start_sim', methods=['POST'])
def start_sim():
    global SIM_RUNNING
    SIM_RUNNING = True
    return jsonify({"started": True})

@app.route('/detect')
def detect():
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Manual Detection - CyberShield IDS</title>
        <style>
            body { font-family: Arial, sans-serif; padding: 20px; background: #1a1a2e; color: white; }
            .container { max-width: 600px; margin: 0 auto; }
            input, select { width: 100%; padding: 10px; margin: 10px 0; border-radius: 5px; border: 1px solid #4361ee; background: rgba(255,255,255,0.1); color: white; }
            button { background: #4361ee; color: white; padding: 15px; border: none; border-radius: 5px; cursor: pointer; width: 100%; font-size: 16px; }
            .result { margin-top: 20px; padding: 20px; border-radius: 10px; background: rgba(255,255,255,0.1); }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Manual Intrusion Detection</h1>
            <form method="POST" action="/predict">
                <input name="packet_size" type="number" placeholder="Packet Size (40-1500)" required>
                <input name="duration" type="number" step="0.01" placeholder="Duration (seconds)" required>
                <input name="src_port" type="number" placeholder="Source Port" required>
                <select name="dst_port">
                    <option value="80">HTTP (80)</option>
                    <option value="443">HTTPS (443)</option>
                    <option value="22">SSH (22)</option>
                    <option value="3306">MySQL (3306)</option>
                    <option value="21">FTP (21)</option>
                </select>
                <input name="failed_logins" type="number" placeholder="Failed Login Attempts" required>
                <button type="submit">Detect Intrusion</button>
            </form>
            <a href="/" style="display: block; text-align: center; margin-top: 20px; color: #4cc9f0;">← Back to Dashboard</a>
        </div>
    </body>
    </html>'''

@app.route('/predict', methods=['POST'])
def predict():
    try:
        packet_size = int(request.form.get('packet_size'))
        duration = float(request.form.get('duration'))
        src_port = int(request.form.get('src_port'))
        dst_port = int(request.form.get('dst_port'))
        failed_logins = int(request.form.get('failed_logins'))
    except:
        return "Invalid input", 400
    
    Xrow = [[packet_size, duration, src_port, dst_port, failed_logins, random.randint(0, 2), datetime.now().hour]]
    try:
        pred = model.predict(Xrow)[0]
    except:
        pred = 0
    
    if int(pred) == 1:
        result = '<div style="background: rgba(247, 37, 133, 0.2); padding: 20px; border-radius: 10px; border-left: 5px solid #f72585;">⚠️ <strong>INTRUSION DETECTED!</strong> - Suspicious activity found</div>'
    else:
        result = '<div style="background: rgba(76, 201, 240, 0.2); padding: 20px; border-radius: 10px; border-left: 5px solid #4cc9f0;">✅ <strong>NORMAL TRAFFIC</strong> - No threats detected</div>'
    
    return f'''
    <!DOCTYPE html>
    <html>
    <head><title>Detection Result</title></head>
    <body style="font-family: Arial; padding: 20px; background: #1a1a2e; color: white;">
        <div style="max-width: 600px; margin: 0 auto;">
            <h1>Detection Result</h1>
            {result}
            <div style="margin-top: 20px;">
                <h3>Input Parameters:</h3>
                <p>Packet Size: {packet_size}</p>
                <p>Duration: {duration}s</p>
                <p>Source Port: {src_port}</p>
                <p>Destination Port: {dst_port}</p>
                <p>Failed Logins: {failed_logins}</p>
            </div>
            <a href="/detect" style="display: block; margin-top: 20px; padding: 10px; background: #4361ee; color: white; text-align: center; text-decoration: none; border-radius: 5px;">Test Another</a>
            <a href="/" style="display: block; margin-top: 10px; text-align: center; color: #4cc9f0;">← Back to Dashboard</a>
        </div>
    </body>
    </html>'''

@app.route('/upload', methods=['POST'])
def upload():
    f = request.files.get('logfile')
    if not f:
        return "No file", 400
    fname = os.path.join(os.getcwd(), f"uploaded_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    f.save(fname)
    return f"Uploaded: {os.path.basename(fname)}"

@app.route('/wireshark_view')
def wireshark_view():
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Wireshark Simulator - CyberShield IDS</title>
        <style>
            body { font-family: monospace; background: #1a1a2e; color: #00ff00; margin: 0; padding: 20px; }
            .header { background: #0f172a; padding: 20px; border-bottom: 2px solid #4361ee; }
            .packet-list { margin-top: 20px; }
            .packet { padding: 10px; border-bottom: 1px solid #333; font-size: 12px; }
            .packet.suspicious { background: rgba(247, 37, 133, 0.1); border-left: 3px solid #f72585; }
            .stats { display: flex; gap: 20px; margin: 20px 0; }
            .stat-box { background: rgba(255,255,255,0.05); padding: 15px; border-radius: 5px; min-width: 150px; }
        </style>
    </head>
    <body>
        <div class="header">
            <h1>📡 Wireshark Packet Simulator</h1>
            <p>Real-time network packet analysis</p>
            <button onclick="location.href='/'" style="background: #4361ee; color: white; border: none; padding: 10px 20px; border-radius: 5px; cursor: pointer;">← Back to Dashboard</button>
        </div>
        <div class="stats">
            <div class="stat-box">Packets: <span id="packetCount">0</span></div>
            <div class="stat-box">TCP: <span id="tcpCount">0</span></div>
            <div class="stat-box">UDP: <span id="udpCount">0</span></div>
            <div class="stat-box">Suspicious: <span id="suspiciousCount">0</span></div>
        </div>
        <div class="packet-list" id="packetList"></div>
        <script>
            function updateWireshark() {
                fetch('/wireshark_data')
                    .then(r => r.json())
                    .then(data => {
                        document.getElementById('packetCount').textContent = data.packets.length;
                        document.getElementById('tcpCount').textContent = data.stats.tcp;
                        document.getElementById('udpCount').textContent = data.stats.udp;
                        document.getElementById('suspiciousCount').textContent = data.stats.suspicious;
                        
                        const packetList = document.getElementById('packetList');
                        packetList.innerHTML = '';
                        data.packets.slice(-20).reverse().forEach(p => {
                            const div = document.createElement('div');
                            div.className = 'packet' + (p.suspicious ? ' suspicious' : '');
                            div.innerHTML = `
                                <strong>${new Date(p.timestamp).toLocaleTimeString()}</strong>
                                ${p.src_ip}:${p.src_port || ''} → ${p.dst_ip}:${p.dst_port || ''}
                                [${p.protocol}] ${p.info}
                                ${p.suspicious ? '🚨' : ''}
                            `;
                            packetList.appendChild(div);
                        });
                    });
                setTimeout(updateWireshark, 1000);
            }
            updateWireshark();
        </script>
    </body>
    </html>'''

@app.route('/wireshark_data')
def wireshark_data():
    packets = wireshark_sim.get_packet_summary(100)
    stats = {
        "tcp": sum(1 for p in packets if p["protocol"] == "TCP"),
        "udp": sum(1 for p in packets if p["protocol"] == "UDP"),
        "suspicious": sum(1 for p in packets if p["suspicious"])
    }
    return jsonify({"packets": packets, "stats": stats})

@app.route('/api/v1/ml/analyze', methods=['POST'])
def ml_analysis():
    data = request.json
    features = [
        data.get('packet_size', 0),
        data.get('duration', 0),
        data.get('src_port', 0),
        data.get('dst_port', 0),
        data.get('failed_logins', 0),
        data.get('protocol_num', 0),
        datetime.now().hour
    ]
    
    try:
        prediction = model.predict([features])[0]
        probability = model.predict_proba([features])[0][1]
    except:
        prediction = 0
        probability = 0.5
    
    return jsonify({
        "is_threat": bool(prediction),
        "confidence": float(probability),
        "features_importance": feature_importance
    })

@app.route('/health_check')
def health_check():
    return jsonify({"status": "healthy", "timestamp": datetime.now().isoformat()})

# ==================== MAIN EXECUTION ====================

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 CyberShield IDS v2.0 - Enhanced Security Platform")
    print("="*60)
    print("📊 Dashboard:         http://127.0.0.1:5000")
    print("🌐 Visualizations:    http://127.0.0.1:5000/visualizations")
    print("🔍 Threat Intel:      http://127.0.0.1:5000/threat-intel")
    print("🕵️‍♂️ Forensics:        http://127.0.0.1:5000/forensics")
    print("🚨 Incident Response: http://127.0.0.1:5000/incident-response")
    print("🎯 Threat Hunting:    http://127.0.0.1:5000/threat-hunting")
    print("⚙️ Settings:          http://127.0.0.1:5000/settings")
    print("🔍 Packet Analyzer:   http://127.0.0.1:5000/wireshark_view")
    print("🎯 Manual Detection:  http://127.0.0.1:5000/detect")
    print("="*60)
    print(f"🤖 ML Model Accuracy: {accuracy}%")
    print(f"⚡ System initialized: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*60 + "\n")
    
    app.run(debug=True, threaded=True, port=5000)