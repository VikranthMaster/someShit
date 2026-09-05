# train_c2_isolation_forest.py
import joblib
import pandas as pd
from nfstream import NFStreamer
from sklearn.ensemble import IsolationForest

# --- 1. Point this at a downloaded CTU-13 scenario ---
PCAP_PATH = "data/ctu13_scenario10.pcap"          # e.g. CTU-13 Scenario 10 (Rbot)
BINETFLOW_PATH = "data/ctu13_scenario10.binetflow" # ground-truth labels shipped alongside it

# --- 2. Extract flows offline (NFStreamer works on files, not just live interfaces) ---
streamer = NFStreamer(
    source=PCAP_PATH,
    statistical_analysis=True,
    splt_analysis=10,
)

rows = []
for flow in streamer:
    rows.append({
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "iat_mean": flow.bidirectional_mean_piat_ms,
        "iat_stddev": flow.bidirectional_stddev_piat_ms,
        "duration_ms": flow.bidirectional_duration_ms,
        "bytes_out_to_in_ratio": flow.src2dst_bytes / max(flow.dst2src_bytes, 1),
        "packets_per_sec": flow.bidirectional_packets / max(flow.bidirectional_duration_ms / 1000.0, 0.001),
    })
flows_df = pd.DataFrame(rows)

# --- 3. Join against CTU-13 ground truth on the 5-tuple ---
labels_df = pd.read_csv(
    BINETFLOW_PATH,
    usecols=["SrcAddr", "Sport", "DstAddr", "Dport", "Label"]
)
labels_df["Label"] = labels_df["Label"].apply(
    lambda x: "Normal" if "Normal" in str(x) else ("Background" if "Background" in str(x) else "Botnet")
)
# Force port columns to strings to fix the merge type mismatch
flows_df["src_port"] = flows_df["src_port"].astype(str)
flows_df["dst_port"] = flows_df["dst_port"].astype(str)
labels_df["Sport"] = labels_df["Sport"].astype(str)
labels_df["Dport"] = labels_df["Dport"].astype(str)

merged = flows_df.merge(
    labels_df,
    left_on=["src_ip", "src_port", "dst_ip", "dst_port"],
    right_on=["SrcAddr", "Sport", "DstAddr", "Dport"],
    how="inner"
)
merged = flows_df.merge(
    labels_df,
    left_on=["src_ip", "src_port", "dst_ip", "dst_port"],
    right_on=["SrcAddr", "Sport", "DstAddr", "Dport"],
    how="inner"
)

# --- 4. Fit Isolation Forest on NORMAL traffic only ---
# (unsupervised: it learns what "normal" looks like, flags deviations at inference time)
feature_cols = ["iat_mean", "iat_stddev", "duration_ms", "bytes_out_to_in_ratio", "packets_per_sec"]
normal_traffic = merged[merged["Label"] == "Normal"][feature_cols].dropna()

model = IsolationForest(
    n_estimators=200,
    contamination=0.02,   # expect ~2% of "normal" to still look borderline
    random_state=42,
)
model.fit(normal_traffic)

joblib.dump(model, "models/c2_isolation_forest.joblib")
print(f"[+] Trained on {len(normal_traffic)} normal flows. Model saved.")

# quick sanity check against known botnet flows in the same capture
botnet_traffic = merged[merged["Label"] == "Botnet"][feature_cols].dropna()
if len(botnet_traffic):
    preds = model.predict(botnet_traffic)  # -1 = anomaly, 1 = normal
    flagged = (preds == -1).sum()
    print(f"[i] Sanity check: flagged {flagged}/{len(botnet_traffic)} known-botnet flows as anomalous.")