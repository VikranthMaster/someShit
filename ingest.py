# ingest.py
from nfstream import NFStreamer
from detectorsbackup import ThreatDetector
import json

def process_live_traffic(interface="veth1"):
    print(f"[*] Pipeline active. Passively sniffing {interface} behind data diode...")
    detector = ThreatDetector()

    streamer = NFStreamer(
        source=interface,
        statistical_analysis=True,
        splt_analysis=10,
        idle_timeout=5,
        active_timeout=5
    )

    for flow in streamer:
        flow_data = {
            "flow_id": f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} [{flow.protocol}]",
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port,
            "duration_ms": flow.bidirectional_duration_ms,
            "src2dst_bytes": flow.src2dst_bytes,
            "dst2src_bytes": flow.dst2src_bytes,
            "bytes_out_to_in_ratio": round(flow.src2dst_bytes / max(flow.dst2src_bytes, 1), 2),
            "packets_per_sec": round(flow.bidirectional_packets / max((flow.bidirectional_duration_ms / 1000), 0.001), 2),
            "application_protocol": flow.application_name,
            "sni_domain": flow.requested_server_name,
            "ja3_fingerprint": flow.client_fingerprint if "TLS" in str(flow.application_name) else None,
            "iat_mean": flow.bidirectional_mean_piat_ms
        }

        alerts = detector.evaluate_flow(flow_data)
        for alert in alerts:
            print("\n[!!!] SECURITY ALERT TRIGGERED:")
            print(json.dumps(alert, indent=2))

if __name__ == "__main__":
    process_live_traffic()
