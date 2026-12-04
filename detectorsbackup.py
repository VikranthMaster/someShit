# detectors.py
import math
import collections
from datetime import datetime, timezone
import time
import joblib
import numpy as np
import os

FANOUT_WINDOW_SECONDS = 60      
FANOUT_ALERT_COOLDOWN = 30      
C2_HISTORY_MAXLEN = 5           
STALE_KEY_TTL = 120             
PRUNE_INTERVAL = 30             

GLOBAL_WINDOW_SECONDS = 5       
GLOBAL_RATE_THRESHOLD = 500     
GLOBAL_ENTROPY_THRESHOLD = 3.5  

def calculate_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = collections.Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())

def calculate_ip_entropy(ip_list) -> float:
    if not ip_list:
        return 0.0
    freq = collections.Counter(ip_list)
    length = len(ip_list)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())
    
class ThreatDetector:
    def __init__(self):
        self.src_fanout = collections.defaultdict(collections.deque)
        self.fanout_last_alert = {}  

        self.c2_history = collections.defaultdict(lambda: collections.deque(maxlen=C2_HISTORY_MAXLEN))
        self.pair_last_seen = {}  

        self.global_arrivals = collections.deque()  
        self.last_prune = time.time()
        
        self.ml_model = None
        model_path = "models/c2_isolation_forest.joblib"
        if os.path.exists(model_path):
            self.ml_model = joblib.load(model_path)
        else:
            print(f"[-] ML Model not found at {model_path}.")

    def _prune_stale(self, now):
        if now - self.last_prune < PRUNE_INTERVAL:
            return
        for ip in list(self.src_fanout.keys()):
            dq = self.src_fanout[ip]
            while dq and now - dq[0][0] > FANOUT_WINDOW_SECONDS:
                dq.popleft()
            if not dq:
                del self.src_fanout[ip]
                self.fanout_last_alert.pop(ip, None)

        for pair in list(self.pair_last_seen.keys()):
            if now - self.pair_last_seen[pair] > STALE_KEY_TTL:
                self.pair_last_seen.pop(pair, None)
                self.c2_history.pop(pair, None)

        self.last_prune = now

    def evaluate_flow(self, flow_data: dict) -> list:
        alerts = []
        now = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        self._prune_stale(now)
        
        src_ip = flow_data["src_ip"]
        dst_ip = flow_data["dst_ip"]
        dst_port = flow_data["dst_port"]
        pps = flow_data["packets_per_sec"]
        byte_ratio = flow_data["bytes_out_to_in_ratio"]
        sni = flow_data["sni_domain"] or ""
        iat_mean = flow_data["iat_mean"]

        if pps > 2000.0 and flow_data["duration_ms"] > 100:
            alerts.append({
                "timestamp": now_iso,
                "flow_id": flow_data["flow_id"],
                "threat_class": "VOLUMETRIC_FLOOD",
                "severity": "CRITICAL" if pps > 3000 else "HIGH",
                "confidence_score": min(round(pps / 4000.0, 2), 0.99),
                "evidence": {
                    "packets_per_sec": pps,
                    "threshold": 2000.0,
                    "duration_ms": flow_data["duration_ms"]
                }
            })

        self.global_arrivals.append((now, src_ip))
        while self.global_arrivals and now - self.global_arrivals[0][0] > GLOBAL_WINDOW_SECONDS:
            self.global_arrivals.popleft()

        window_ips = [ip for _, ip in self.global_arrivals]
        window_rate = len(window_ips) / GLOBAL_WINDOW_SECONDS
        if window_rate > GLOBAL_RATE_THRESHOLD:
            ip_entropy = calculate_ip_entropy(window_ips)
            if ip_entropy > GLOBAL_ENTROPY_THRESHOLD:
                alerts.append({
                    "timestamp": now_iso,
                    "flow_id": flow_data["flow_id"],
                    "threat_class": "VOLUMETRIC_FLOOD",
                    "severity": "CRITICAL",
                    "confidence_score": min(round(ip_entropy / 6.0, 2), 0.99),
                    "evidence": {
                        "flows_per_sec_window": round(window_rate, 2),
                        "source_ip_entropy": round(ip_entropy, 3),
                        "unique_sources_in_window": len(set(window_ips)),
                        "window_seconds": GLOBAL_WINDOW_SECONDS,
                        "detection_basis": "spoofed_source_fanin"
                    }
                })

        if sni:
            domain_core = sni.split(".")[0]
            entropy = calculate_shannon_entropy(domain_core)
            if entropy > 3.6 and len(domain_core) > 14:
                alerts.append({
                    "timestamp": now_iso,
                    "flow_id": flow_data["flow_id"],
                    "threat_class": "DGA_DNS_TUNNELING",
                    "severity": "HIGH",
                    "confidence_score": min(round(entropy / 4.5, 2), 0.95),
                    "evidence": {
                        "domain": sni,
                        "shannon_entropy": round(entropy, 3),
                        "query_length": len(sni)
                    }
                })

        if byte_ratio > 10.0 and flow_data["src2dst_bytes"] > 50000:
            alerts.append({
                "timestamp": now_iso,
                "flow_id": flow_data["flow_id"],
                "threat_class": "DATA_EXFILTRATION",
                "severity": "HIGH",
                "confidence_score": 0.88,
                "evidence": {
                    "out_to_in_byte_ratio": byte_ratio,
                    "bytes_sent": flow_data["src2dst_bytes"],
                    "bytes_received": flow_data["dst2src_bytes"]
                }
            })

        dq = self.src_fanout[src_ip]
        dq.append((now, dst_ip, dst_port))
        while dq and now - dq[0][0] > FANOUT_WINDOW_SECONDS:
            dq.popleft()

        fanout_count = len(set((d, p) for _, d, p in dq))
        last_alert = self.fanout_last_alert.get(src_ip, 0)
        if fanout_count > 15 and (now - last_alert) > FANOUT_ALERT_COOLDOWN:
            alerts.append({
                "timestamp": now_iso,
                "flow_id": flow_data["flow_id"],
                "threat_class": "RECON_PORT_SCAN",
                "severity": "MEDIUM",
                "confidence_score": min(round(fanout_count / 30.0, 2), 0.95),
                "evidence": {
                    "unique_targets_contacted": fanout_count,
                    "window_seconds": FANOUT_WINDOW_SECONDS,
                    "source_ip": src_ip
                }
            })
            self.fanout_last_alert[src_ip] = now

       
        dst_ip_str = str(dst_ip)
        is_bcast_mcast = dst_ip_str.startswith("224.") or dst_ip_str == "255.255.255.255" or dst_ip_str.endswith(".255")
        is_lan_noise = int(dst_port) in [67, 68, 137, 138, 5353] or "ICMP" in flow_data["flow_id"] or "[2]" in flow_data["flow_id"]

        if self.ml_model and flow_data["duration_ms"] > 0 and flow_data["iat_mean"] > 0 and not (is_bcast_mcast or is_lan_noise):
            features = np.array([[
                flow_data["iat_mean"],
                flow_data.get("iat_stddev", 0), 
                flow_data["duration_ms"],
                flow_data["bytes_out_to_in_ratio"],
                flow_data["packets_per_sec"]
            ]])
            
            prediction = self.ml_model.predict(features)[0]
            
            if prediction == -1:
                raw_score = self.ml_model.decision_function(features)[0]
                confidence = round(min(max(abs(raw_score) * 2, 0.5), 0.99), 2)
                
                alerts.append({
                    "timestamp": now_iso,
                    "flow_id": flow_data["flow_id"],
                    "threat_class": "ML_ANOMALY_BOTNET",
                    "severity": "CRITICAL",
                    "confidence_score": confidence,
                    "evidence": {
                        "model": "IsolationForest",
                        "anomaly_score": round(raw_score, 4),
                        "iat_mean": round(flow_data["iat_mean"], 2)
                    }
                })
        return alerts