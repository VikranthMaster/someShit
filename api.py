# api.py
import asyncio
import threading
import time
import uvicorn
from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from nfstream import NFStreamer
from detectorsbackup import ThreatDetector
from fastapi.responses import FileResponse

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 58: "ICMPv6"}

def proto_name(proto_num):
    return PROTO_NAMES.get(proto_num, str(proto_num))

app = FastAPI(title="Passive AI Threat Pipeline")
app.add_middleware(CORSMiddleware, allow_origins=["*"])

alert_queue = asyncio.Queue(maxsize=2000)
loop = None

def _safe_queue_put(payload):
    """Push to the alert queue without ever blocking the sniffer thread. If the
    queue is full (dashboard disconnected or slow), drop the oldest item rather
    than stalling packet processing or raising QueueFull across threads."""
    if not (loop and loop.is_running()):
        return

    async def _put():
        if alert_queue.full():
            try:
                alert_queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        await alert_queue.put(payload)

    asyncio.run_coroutine_threadsafe(_put(), loop)

def run_packet_sniffer():
    """Runs in a background thread to passively sniff veth1 without blocking the API."""
    print("[*] Sniffer thread active on veth1...")
    detector = ThreatDetector()
    try:
        streamer = NFStreamer(
            source="wlan0",
            statistical_analysis=True,
            splt_analysis=10,
            idle_timeout=5,
            active_timeout=5
        )
    except Exception as e:
        print(f"[!] FATAL: could not start NFStreamer on veth1: {e}")
        print("[!] Check: running as root? does interface veth1 exist and is it up?")
        return
    
    flow_count = 0
    byte_count = 0
    start_time = time.time()
    
    for flow in streamer:
        try:
            flow_count += 1
            byte_count += flow.src2dst_bytes + flow.dst2src_bytes

            elapsed = time.time() - start_time
            if elapsed >= 2.0:
                stats = {
                    "type": "METRICS",
                    "flows_per_sec": round(flow_count / elapsed, 2),
                    "mbps_sustained": round((byte_count * 8) / 1_000_000 / elapsed, 2)
                }
                _safe_queue_put(stats)
                flow_count = 0
                byte_count = 0
                start_time = time.time()

            flow_data = {
                "flow_id": f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} [{proto_name(flow.protocol)}]",
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "dst_port": flow.dst_port,
                "duration_ms": flow.bidirectional_duration_ms,
                "src2dst_bytes": flow.src2dst_bytes,
                "dst2src_bytes": flow.dst2src_bytes,
                "bytes_out_to_in_ratio": round(flow.src2dst_bytes / max(flow.dst2src_bytes, 1), 2),
                "packets_per_sec": round(flow.bidirectional_packets / (flow.bidirectional_duration_ms / 1000.0), 2) if flow.bidirectional_duration_ms > 0 and flow.bidirectional_packets > 1 else 0.0,
                "application_protocol": flow.application_name,
                "sni_domain": flow.requested_server_name,
                "ja3_fingerprint": flow.client_fingerprint if "TLS" in str(flow.application_name) else None,
                "iat_mean": flow.bidirectional_mean_piat_ms
            }

            alerts = detector.evaluate_flow(flow_data)
            for alert in alerts:
                wrapped_alert = {"type": "ALERT", "data": alert}
                _safe_queue_put(wrapped_alert)

        except Exception as e:
            print(f"[!] Error processing flow, skipping: {e}")
            continue

@app.on_event("startup")
async def startup_event():
    global loop
    loop = asyncio.get_running_loop()
    threading.Thread(target=run_packet_sniffer, daemon=True).start()

@app.get("/")
async def get_dashboard():
    return FileResponse("dashboardbackup.html")

@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await websocket.accept()
    print("[*] Dashboard connected to WebSocket.")
    try:
        while True:
            payload = await alert_queue.get()
            await websocket.send_json(payload)
    except Exception as e:
        print(f"[-] Dashboard disconnected: {e}")

if __name__ == "__main__":
    uvicorn.run("api:app", host="0.0.0.0", port=8000, reload=False)
