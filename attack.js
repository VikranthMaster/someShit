// attack.js
const targetIP = (window.location.hostname && window.location.hostname !== "localhost" && window.location.hostname !== "127.0.0.1")
    ? window.location.hostname
    : "192.168.0.167";

document.getElementById("target-ip-display").textContent = `${targetIP} (wlan0)`;

function logMsg(msg, type = "") {
    const box = document.getElementById("console-log");
    const entry = document.createElement("div");
    entry.className = `log-entry ${type}`;
    const now = new Date().toLocaleTimeString([], { hour12: false });
    entry.innerHTML = `<span class="log-time">[${now}]</span>${msg}`;
    box.appendChild(entry);
    box.scrollTop = box.scrollHeight;
}

// [A] Volumetric Flood
function launchDDoS() {
    logMsg("VECTOR_A: Dispatching high-rate connection flood (65 flows)...", "dispatch");
    let count = 0;
    let flood = setInterval(() => {
        for (let i = 0; i < 4; i++) {
            let port = 8000 + (count % 5);
            new Image().src = `http://${targetIP}:${port}/flood_${Date.now()}_${Math.random()}`;
            count++;
        }
        if (count >= 65) {
            clearInterval(flood);
            logMsg("VECTOR_A: Burst complete. Awaiting 5s NFStream idle timeout...", "success");
        }
    }, 60);
}

// [B] Botnet C2 Beaconing
function launchC2Beacon() {
    logMsg("VECTOR_B: Transmitting C2 beacon (1/5) -> :8888 (interval=1.0s)", "dispatch");
    let sample = 1;
    new Image().src = `http://${targetIP}:8888/beacon?s=${sample}&t=${Date.now()}`;
    
    let beaconTimer = setInterval(() => {
        sample++;
        logMsg(`VECTOR_B: Transmitting C2 beacon (${sample}/5) -> :8888 (interval=1.0s)`, "dispatch");
        new Image().src = `http://${targetIP}:8888/beacon?s=${sample}&t=${Date.now()}`;
        
        if (sample >= 5) {
            clearInterval(beaconTimer);
            logMsg("VECTOR_B: 5 periodic beacons sent. Awaiting flow export...", "success");
        }
    }, 1000);
}

// [C] DGA & DNS Tunnelling
function launchDGA() {
    logMsg("VECTOR_C: Triggering high-entropy DGA & DNS tunnel queries...", "dispatch");
    const dgaList = [
        "x9q8w7z6v5b4n3m2k1j0h9g8f7d6s5a4.com",
        "k8j7h6g5f4d3s2a1p0o9i8u7y6t5r4e3w2q1.net",
        "z1x2c3v4b5n6m7q8w9e0r1t2y3u4i5o6p7.org"
    ];
    dgaList.forEach((domain, idx) => {
        setTimeout(() => {
            fetch(`https://${domain}/tunnel`, { mode: 'no-cors' }).catch(() => {});
        }, idx * 200);
    });
    setTimeout(() => {
        logMsg("VECTOR_C: DGA queries transmitted. Awaiting 5s flow export...", "success");
    }, 800);
}

// [D] Malware in Encrypted Sessions
function launchEncryptedMalware() {
    logMsg("VECTOR_D: Initiating anomalous TLS ClientHello burst (:443/:8443)...", "dispatch");
    const tlsPorts = [443, 8443, 9443, 443, 8443];
    tlsPorts.forEach((p, idx) => {
        setTimeout(() => {
            fetch(`https://${targetIP}:${p}/c2_tls_${Date.now()}`, { mode: 'no-cors' }).catch(() => {});
        }, idx * 150);
    });
    setTimeout(() => {
        logMsg("VECTOR_D: TLS handshake sequence complete. Awaiting 5s flow export...", "success");
    }, 900);
}

// [E] Recon & Port Scanning
function launchRecon() {
    logMsg("VECTOR_E: Sweeping TCP ports 8001 -> 8025 (50ms pacing)...", "dispatch");
    let port = 8001;
    let scanner = setInterval(() => {
        new Image().src = `http://${targetIP}:${port}/scan?t=${Date.now()}`;
        port++;
        if (port > 8025) {
            clearInterval(scanner);
            logMsg("VECTOR_E: 25-port fan-out complete. Awaiting 5s flow export...", "success");
        }
    }, 50);
}

// [F] Data Exfiltration
function launchExfiltration() {
    logMsg("VECTOR_F: Pushing 85KB outbound asymmetric payload to :8000...", "dispatch");
    const exfilPayload = "EXFIL_DATA_BLOCK_".repeat(5000);
    fetch(`http://${targetIP}:8000/?exfil=${Date.now()}`, {
        method: 'POST',
        mode: 'no-cors',
        body: exfilPayload
    }).catch(() => {});
    
    setTimeout(() => {
        logMsg("VECTOR_F: Outbound transfer complete. Awaiting 5s flow export...", "success");
    }, 800);
}
