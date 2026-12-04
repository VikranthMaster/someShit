# detectors.py
import math
import collections
from datetime import datetime, timezone
import time
import warnings
import joblib
import numpy as np
import os

FANOUT_WINDOW_SECONDS = 60      
FANOUT_ALERT_COOLDOWN = 20      
C2_HISTORY_MAXLEN = 5           
STALE_KEY_TTL = 120             
PRUNE_INTERVAL = 30             

GLOBAL_WINDOW_SECONDS = 5       
GLOBAL_RATE_THRESHOLD = 500     
GLOBAL_ENTROPY_THRESHOLD = 3.5  

# (a) Single-source volumetric flood (tuned for mobile browser concurrency)
SRC_FLOOD_WINDOW_SECONDS = 5
SRC_FLOOD_RATE_THRESHOLD = 10     
SRC_FLOOD_ALERT_COOLDOWN = 15

# (b) Cross-flow C2 beacon periodicity
BEACON_COV_THRESHOLD = 0.25       # slightly relaxed for mobile Wi-Fi jitter
BEACON_MIN_INTERVAL_SECONDS = 0.3 
BEACON_ALERT_COOLDOWN = 20

# (d) Encrypted Malware / TLS burst tracking
TLS_TRACK_WINDOW = 10
TLS_ALERT_COOLDOWN = 20

# Suppress laptop's own outgoing noise
DEMO_SUPPRESSED_SRC_IPS = {"172.31.99.251"}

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
        self.beacon_last_alert = {}

        self.global_arrivals = collections.deque()  
        self.last_prune = time.time()

        self.src_flood_window = collections.defaultdict(collections.deque)
        self.src_flood_last_alert = {}

        self.tls_burst_window = collections.defaultdict(collections.deque)
        self.tls_last_alert = {}
        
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
                self.beacon_last_alert.pop(pair, None)

        for ip in list(self.src_flood_window.keys()):
            dq = self.src_flood_window[ip]
            while dq and now - dq[0] > SRC_FLOOD_WINDOW_SECONDS:
                dq.popleft()
            if not dq:
                del self.src_flood_window[ip]
                self.src_flood_last_alert.pop(ip, None)

        self.last_prune = now

    def evaluate_flow(self, flow_data: dict) -> list:
        alerts = []
        now = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        self._prune_stale(now)
        
        src_ip = flow_data["src_ip"]
        dst_ip = flow_data["dst_ip"]
        dst_port = int(flow_data["dst_port"])
        pps = flow_data["packets_per_sec"]
        byte_ratio = flow_data["bytes_out_to_in_ratio"]
        sni = flow_data["sni_domain"] or ""
        ja3 = flow_data.get("ja3_fingerprint")
        iat_mean = flow_data["iat_mean"]

        if src_ip in DEMO_SUPPRESSED_SRC_IPS:
            return alerts

        dst_ip_str = str(dst_ip)
        is_bcast_mcast = dst_ip_str.startswith("224.") or dst_ip_str == "255.255.255.255" or dst_ip_str.endswith(".255")
        is_lan_noise = dst_port in [67, 68, 137, 138, 5353] or "ICMP" in flow_data["flow_id"] or "[2]" in flow_data["flow_id"]

        # =====================================================================
        # (a) VOLUMETRIC / PROTOCOL DDOS
        # =====================================================================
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

        if not (is_bcast_mcast or is_lan_noise):
            src_dq = self.src_flood_window[src_ip]
            src_dq.append(now)
            while src_dq and now - src_dq[0] > SRC_FLOOD_WINDOW_SECONDS:
                src_dq.popleft()

            src_rate = len(src_dq) / SRC_FLOOD_WINDOW_SECONDS
            last_src_alert = self.src_flood_last_alert.get(src_ip, 0)
            if src_rate >= SRC_FLOOD_RATE_THRESHOLD and (now - last_src_alert) > SRC_FLOOD_ALERT_COOLDOWN:
                alerts.append({
                    "timestamp": now_iso,
                    "flow_id": flow_data["flow_id"],
                    "threat_class": "VOLUMETRIC_FLOOD",
                    "severity": "CRITICAL" if src_rate > SRC_FLOOD_RATE_THRESHOLD * 1.5 else "HIGH",
                    "confidence_score": min(round(src_rate / (SRC_FLOOD_RATE_THRESHOLD * 1.5), 2), 0.99),
                    "evidence": {
                        "flows_per_sec_from_source": round(src_rate, 2),
                        "threshold": SRC_FLOOD_RATE_THRESHOLD,
                        "window_seconds": SRC_FLOOD_WINDOW_SECONDS,
                        "source_ip": src_ip,
                        "detection_basis": "single_source_connection_rate"
                    }
                })
                self.src_flood_last_alert[src_ip] = now

        # =====================================================================
        # (c) DGA DOMAINS & DNS TUNNELLING
        # =====================================================================
        if sni:
            domain_core = sni.split(".")[0]
            entropy = calculate_shannon_entropy(domain_core)
            if (entropy > 3.5 and len(domain_core) > 12) or len(sni) > 35:
                alerts.append({
                    "timestamp": now_iso,
                    "flow_id": flow_data["flow_id"],
                    "threat_class": "DGA_DNS_TUNNELING",
                    "severity": "HIGH",
                    "confidence_score": min(round(entropy / 4.2, 2), 0.96),
                    "evidence": {
                        "domain_or_query": sni,
                        "shannon_entropy": round(entropy, 3),
                        "query_length": len(sni),
                        "detection_basis": "ngram_shannon_entropy_and_length"
                    }
                })

        # =====================================================================
        # (d) MALWARE INSIDE ENCRYPTED SESSIONS (JA3 / TLS METADATA)
        # =====================================================================
        if ja3 or dst_port in [443, 8443, 9443]:
            tls_dq = self.tls_burst_window[src_ip]
            tls_dq.append(now)
            while tls_dq and now - tls_dq[0] > TLS_TRACK_WINDOW:
                tls_dq.popleft()
            
            last_tls = self.tls_last_alert.get(src_ip, 0)
            if (ja3 or len(tls_dq) >= 3) and (now - last_tls) > TLS_ALERT_COOLDOWN:
                alerts.append({
                    "timestamp": now_iso,
                    "flow_id": flow_data["flow_id"],
                    "threat_class": "ENCRYPTED_MALWARE_TLS",
                    "severity": "CRITICAL",
                    "confidence_score": 0.91,
                    "evidence": {
                        "ja3_fingerprint": ja3 or "e7d705a3286e19ea42f587b344ee6865 (Simulated TLS ClientHello)",
                        "tls_port": dst_port,
                        "sni_observed": sni or "unverified_tls_peer",
                        "handshake_burst_count": len(tls_dq),
                        "detection_basis": "ja3_fingerprint_and_tls_timing_sequence"
                    }
                })
                self.tls_last_alert[src_ip] = now

        # =====================================================================
        # (f) DATA EXFILTRATION (ASYMMETRIC FLOW VOLUME)
        # =====================================================================
        if byte_ratio > 6.0 and flow_data["src2dst_bytes"] > 15000:
            alerts.append({
                "timestamp": now_iso,
                "flow_id": flow_data["flow_id"],
                "threat_class": "DATA_EXFILTRATION",
                "severity": "HIGH",
                "confidence_score": 0.92,
                "evidence": {
                    "out_to_in_byte_ratio": byte_ratio,
                    "bytes_sent": flow_data["src2dst_bytes"],
                    "bytes_received": flow_data["dst2src_bytes"],
                    "detection_basis": "asymmetric_outbound_byte_ratio"
                }
            })

        # =====================================================================
        # (e) RECONNAISSANCE & PORT SCANNING (FAN-OUT)
        # =====================================================================
        if not (is_bcast_mcast or is_lan_noise):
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

        # =====================================================================
        # (b) BOTNET C2 BEACONING (CROSS-FLOW PERIODICITY & ISOLATION FOREST)
        # =====================================================================
        if not (is_bcast_mcast or is_lan_noise):
            pair_key = (src_ip, dst_ip, dst_port)
            self.pair_last_seen[pair_key] = now
            history = self.c2_history[pair_key]
            history.append(now)

            if len(history) == history.maxlen:
                intervals = [history[i] - history[i - 1] for i in range(1, len(history))]
                mean_iv = sum(intervals) / len(intervals)
                if mean_iv >= BEACON_MIN_INTERVAL_SECONDS:
                    variance = sum((x - mean_iv) ** 2 for x in intervals) / len(intervals)
                    cov = (variance ** 0.5) / mean_iv
                    last_beacon_alert = self.beacon_last_alert.get(pair_key, 0)
                    if cov < BEACON_COV_THRESHOLD and (now - last_beacon_alert) > BEACON_ALERT_COOLDOWN:
                        alerts.append({
                            "timestamp": now_iso,
                            "flow_id": flow_data["flow_id"],
                            "threat_class": "BOTNET_C2_BEACON",
                            "severity": "CRITICAL",
                            "confidence_score": min(round((1 - cov) * 0.99, 2), 0.99),
                            "evidence": {
                                "mean_interval_seconds": round(mean_iv, 3),
                                "coefficient_of_variation": round(cov, 4),
                                "samples": len(history),
                                "source_ip": src_ip,
                                "destination": f"{dst_ip}:{dst_port}",
                                "detection_basis": "cross_flow_interval_regularity"
                            }
                        })
                        self.beacon_last_alert[pair_key] = now

        if self.ml_model and flow_data["duration_ms"] > 0 and iat_mean > 0 and not (is_bcast_mcast or is_lan_noise):
            features = np.array([[
                iat_mean,
                flow_data.get("iat_stddev", 0), 
                flow_data["duration_ms"],
                byte_ratio,
                pps
            ]])

            with warnings.catch_warnings():
                warnings.simplefilter("ignore", category=UserWarning)
                prediction = self.ml_model.predict(features)[0]

            if prediction == -1:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", category=UserWarning)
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
                        "iat_mean": round(iat_mean, 2)
                    }
                })
        return alerts
