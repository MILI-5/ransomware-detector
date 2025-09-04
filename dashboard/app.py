import streamlit as st
import pandas as pd
import psutil
import time
import os
import plotly.express as px
import requests
import pydeck as pdk
import hashlib
from sklearn.ensemble import IsolationForest
import numpy as np

LOG_FILE = "detector.log"
BASELINE_HASHES = {}  # simple in-memory FIM baseline

# -------------------- Streamlit Setup --------------------
st.set_page_config(page_title="SOC Ransomware Dashboard", layout="wide")

st.markdown("""
    <style>
    .big-font { font-size:28px !important; font-weight: bold; }
    .critical { color: red; font-size:22px; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

st.title("🛡️ Advanced SOC Ransomware Detection Dashboard")

# -------------------- Sidebar --------------------
refresh_rate = st.sidebar.slider("Refresh Interval (sec)", 1, 30, 5)
tab = st.sidebar.radio("Navigation", [
    "📊 Dashboard",
    "🚨 Alerts",
    "⚙️ Processes",
    "🖥️ System Health",
    "🌍 Attack Map",
    "🌐 Network",
    "📝 File Integrity"
])

# -------------------- Load Logs (Safe) --------------------
def load_logs():
    """Load detector.log safely into a DataFrame with timestamp, level, and message."""
    columns = ["timestamp", "level", "message"]

    if not os.path.exists(LOG_FILE):
        return pd.DataFrame(columns=columns)

    with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    data = []
    for line in lines:
        parts = line.strip().split(" ", 3)
        if len(parts) >= 4:
            ts = f"{parts[0]} {parts[1]}"
            lvl = parts[2].upper()
            msg = parts[3]
            data.append({"timestamp": ts, "level": lvl, "message": msg})
        elif line.strip():
            data.append({"timestamp": "", "level": "INFO", "message": line.strip()})

    return pd.DataFrame(data, columns=columns)

df = load_logs()
if not df.empty:
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

# -------------------- Threat Intelligence --------------------
def check_virus_total(ip):
    """Check IP reputation with VirusTotal (placeholder)."""
    API_KEY = "your_api_key_here"
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=10)
        if r.status_code == 200:
            data = r.json()
            malicious = data["data"]["attributes"]["last_analysis_stats"]["malicious"]
            return malicious
    except Exception:
        return None
    return None

# -------------------- MITRE Mapping --------------------
MITRE_MAP = {
    "Registry": "T1112 – Modify Registry",
    "Process": "T1059 – Command and Scripting Interpreter",
    "Encryption": "T1486 – Data Encrypted for Impact",
    "File": "T1070 – Indicator Removal",
}

def mitre_mapping(message):
    for k, v in MITRE_MAP.items():
        if k.lower() in message.lower():
            return v
    return "Unknown"

# -------------------- File Integrity --------------------
def compute_file_hash(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None

def check_file_integrity(paths):
    changed = []
    for p in paths:
        h = compute_file_hash(p)
        if not h:
            continue
        if p not in BASELINE_HASHES:
            BASELINE_HASHES[p] = h
        elif BASELINE_HASHES[p] != h:
            changed.append((p, BASELINE_HASHES[p], h))
            BASELINE_HASHES[p] = h
    return changed

# -------------------- Tabs --------------------
if tab == "📊 Dashboard":
    st.subheader("📈 Overview Metrics")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Alerts", len(df))
    col2.metric("Critical Alerts", len(df[df["level"] == "CRITICAL"]))
    col3.metric("Warnings", len(df[df["level"] == "WARNING"]))
    col4.metric("Info Logs", len(df[df["level"] == "INFO"]))

    if not df.empty:
        # Alerts over time
        counts = df.groupby([df["timestamp"].dt.floor("min"), "level"]).size().reset_index(name="count")
        fig = px.line(counts, x="timestamp", y="count", color="level", markers=True, title="Alerts Over Time")
        st.plotly_chart(fig, use_container_width=True)

        # Severity distribution
        fig2 = px.pie(df, names="level", title="Alert Severity Distribution")
        st.plotly_chart(fig2, use_container_width=True)

        # Anomaly detection
        df_counts = df.groupby(df["timestamp"].dt.minute).size().reset_index(name="count")
        if not df_counts.empty:
            X = np.array(df_counts['count']).reshape(-1, 1)
            model = IsolationForest(contamination=0.1)
            preds = model.fit_predict(X)
            df_counts['anomaly'] = preds
            fig3 = px.scatter(df_counts, x="index", y="count",
                              color=df_counts['anomaly'].map({-1: "Anomaly", 1: "Normal"}))
            fig3.update_layout(title="Anomaly Detection in Alert Rates")
            st.plotly_chart(fig3, use_container_width=True)

elif tab == "🚨 Alerts":
    st.subheader("🔎 Alert Log Viewer")
    if df.empty:
        st.warning("No alerts logged yet.")
    else:
        df["MITRE"] = df["message"].apply(mitre_mapping)
        st.dataframe(df.tail(50), use_container_width=True)
        st.download_button("⬇️ Export Alerts", df.to_csv(index=False), "alerts.csv")

elif tab == "⚙️ Processes":
    st.subheader("🛠 Running Processes")
    procs = [(p.info["pid"], p.info["name"]) for p in psutil.process_iter(["pid", "name"])]
    proc_df = pd.DataFrame(procs, columns=["PID", "Process"])
    st.dataframe(proc_df, use_container_width=True)

elif tab == "🖥️ System Health":
    st.subheader("📊 System Health Metrics")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("CPU Usage", f"{psutil.cpu_percent()}%")
    col2.metric("Memory Usage", f"{psutil.virtual_memory().percent}%")
    col3.metric("Disk Usage", f"{psutil.disk_usage('/').percent}%")
    col4.metric("Processes", len(psutil.pids()))

elif tab == "🌍 Attack Map":
    st.subheader("🌍 Suspicious IP Connections with Live Feed")
    if df.empty:
        st.info("No IP alerts detected yet...")
    else:
        # Extract possible IPs
        suspicious_ips = []
        for msg in df["message"]:
            for token in msg.split():
                if token.replace(".", "").isdigit() and token.count(".") == 3:
                    suspicious_ips.append(token)

        suspicious_ips = list(set(suspicious_ips))
        geo_data = []
        for ip in suspicious_ips:
            try:
                resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,lat,lon,query", timeout=5)
                data = resp.json()
                if data["status"] == "success":
                    info = {"ip": data["query"], "country": data["country"], "lat": data["lat"], "lon": data["lon"]}
                    info["malicious_reports"] = check_virus_total(ip)
                    geo_data.append(info)
            except Exception:
                continue

        col1, col2 = st.columns([2, 1])
        if geo_data:
            map_df = pd.DataFrame(geo_data)
            view_state = pdk.ViewState(latitude=20, longitude=0, zoom=1.5)
            layer = pdk.Layer("ScatterplotLayer", data=map_df,
                              get_position="[lon, lat]", get_radius=400000,
                              get_color=[255, 0, 0], pickable=True)
            tooltip = {"text": "IP: {ip}\nCountry: {country}\nMalicious: {malicious_reports}"}
            col1.pydeck_chart(pdk.Deck(layers=[layer], initial_view_state=view_state, tooltip=tooltip))
            col1.write(map_df)

        # Live scrolling feed
        if not df.empty:
            with col2:
                st.markdown("### 🔴 Live Alert Feed")
                for _, row in df.tail(15).iterrows():
                    st.text(f"[{row['level']}] {row['message']}")

elif tab == "🌐 Network":
    st.subheader("🌐 Active Network Connections")
    conns = psutil.net_connections(kind="inet")
    data = [{"laddr": f"{c.laddr.ip}:{c.laddr.port}",
             "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
             "status": c.status} for c in conns if c.laddr]
    net_df = pd.DataFrame(data)
    st.dataframe(net_df, use_container_width=True)

elif tab == "📝 File Integrity":
    st.subheader("📝 File Integrity Monitoring")
    watch_files = ["detector.log", "dashboard.py"]  # demo paths
    changes = check_file_integrity(watch_files)
    if changes:
        st.error("⚠️ File Integrity Alerts Detected!")
        for old, new in [(c[1], c[2]) for c in changes]:
            st.write(f"Hash changed: {old} → {new}")
    else:
        st.success("✅ No file changes detected.")
