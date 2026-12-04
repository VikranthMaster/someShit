// dashboard.js
function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = String(str ?? "");
    return div.innerHTML;
}

const MAX_FEED_CARDS = 200;
let ws;
let reconnectDelay = 1000;
let isPaused = false;
let activeFilter = "ALL";
let totalCount = 0;
let critHighCount = 0;

const statusText = document.getElementById("ws-status");
const statusDot = document.getElementById("ws-dot");
const feed = document.getElementById("feed");
const emptyState = document.getElementById("empty-state");

// Toolbar Controls
document.getElementById("filter-bar").addEventListener("click", (e) => {
    const btn = e.target.closest(".btn-filter");
    if (!btn) return;
    document.querySelectorAll(".btn-filter").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeFilter = btn.dataset.filter;
    applyFilter();
});

document.getElementById("btn-pause").addEventListener("click", (e) => {
    isPaused = !isPaused;
    e.target.textContent = isPaused ? "Resume Stream" : "Pause Stream";
    e.target.style.borderColor = isPaused ? "var(--sev-medium)" : "";
    e.target.style.color = isPaused ? "var(--sev-medium)" : "";
});

document.getElementById("btn-clear").addEventListener("click", () => {
    feed.querySelectorAll(".alert-item").forEach(el => el.remove());
    totalCount = 0;
    critHighCount = 0;
    document.getElementById("total-alerts").innerText = "0";
    document.getElementById("crit-alerts").innerText = "0";
    emptyState.style.display = "block";
});

function applyFilter() {
    feed.querySelectorAll(".alert-item").forEach(item => {
        if (activeFilter === "ALL" || item.dataset.severity === activeFilter) {
            item.style.display = "";
        } else {
            item.style.display = "none";
        }
    });
}

function renderEvidenceBoxes(evidenceObj) {
    if (!evidenceObj || typeof evidenceObj !== "object") return "";
    return Object.entries(evidenceObj).map(([k, v]) => `
        <div class="ev-box">
            <div class="ev-key">${escapeHtml(k.replace(/_/g, " "))}</div>
            <div class="ev-val">${escapeHtml(v)}</div>
        </div>
    `).join("");
}

function connect() {
    const wsHost = location.hostname || "localhost";
    ws = new WebSocket(`ws://${wsHost}:8000/ws/alerts`);

    ws.onopen = () => {
        statusText.innerText = "STREAM ONLINE";
        statusDot.className = "status-dot online";
        reconnectDelay = 1000;
    };

    ws.onclose = () => {
        statusText.innerText = `RECONNECTING (${reconnectDelay / 1000}s)`;
        statusDot.className = "status-dot offline";
        setTimeout(connect, reconnectDelay);
        reconnectDelay = Math.min(reconnectDelay * 2, 30000);
    };

    ws.onerror = () => ws.close();

    ws.onmessage = (event) => {
        const payload = JSON.parse(event.data);

        if (payload.type === "METRICS") {
            document.getElementById("fps").innerText = Number(payload.flows_per_sec).toFixed(2);
            document.getElementById("mbps").innerText = Number(payload.mbps_sustained).toFixed(2);
        } 
        else if (payload.type === "ALERT" && !isPaused) {
            if (emptyState) emptyState.style.display = "none";

            const alert = payload.data;
            const sev = escapeHtml(alert.severity);
            const timeStr = new Date(alert.timestamp).toLocaleTimeString([], { hour12: false });
            const confPct = Math.round(Number(alert.confidence_score) * 100) + "%";

            totalCount++;
            if (sev === "CRITICAL" || sev === "HIGH") critHighCount++;
            document.getElementById("total-alerts").innerText = totalCount;
            document.getElementById("crit-alerts").innerText = critHighCount;

            const item = document.createElement("div");
            item.className = `alert-item ${sev}`;
            item.dataset.severity = sev;

            if (activeFilter !== "ALL" && activeFilter !== sev) {
                item.style.display = "none";
            }

            item.innerHTML = `
                <div class="alert-row">
                    <div class="cell-time">${escapeHtml(timeStr)}</div>
                    <div><span class="sev-pill ${sev}">${sev}</span></div>
                    <div class="cell-class">${escapeHtml(alert.threat_class)}</div>
                    <div class="cell-flow" title="${escapeHtml(alert.flow_id)}">${escapeHtml(alert.flow_id)}</div>
                    <div class="cell-conf">${escapeHtml(confPct)}</div>
                    <div class="cell-Action">[+]</div>
                </div>
                <div class="evidence-drawer">
                    <div class="evidence-grid">
                        ${renderEvidenceBoxes(alert.evidence)}
                    </div>
                </div>
            `;

            item.querySelector(".alert-row").addEventListener("click", () => {
                item.classList.toggle("expanded");
                const indicator = item.querySelector(".cell-Action");
                indicator.textContent = item.classList.contains("expanded") ? "[-]" : "[+]";
            });

            feed.insertBefore(item, feed.firstChild);

            const items = feed.querySelectorAll(".alert-item");
            if (items.length > MAX_FEED_CARDS) {
                items[items.length - 1].remove();
            }
        }
    };
}

connect();
