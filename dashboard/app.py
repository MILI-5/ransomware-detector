# dashboard/app.py
"""
Advanced SOC Dashboard for Ransomware Detection (enterprise features)
Run: streamlit run dashboard/app.py

Notes:
- This is read-only / safe. SOAR buttons simulate responses by writing to actions.log.
- Put your API keys in environment vars (VT_API_KEY, ABUSEIPDB_KEY) if you want live threat intel.
- Autorefresh removed to avoid compatibility/infinite-loop issues; see comment at bottom for safe options.
"""

import os
import re
import hashlib
import json
from datetime import datetime, timedelta

import streamlit as st
import pandas as pd
import numpy as np
import psutil
import requests
import plotly.express as px
import plotly.graph_objects as go
import pydeck as pdk
import networkx as nx

from sklearn.ensemble import IsolationForest

# ------------------ Config ------------------
LOG_FILE = os.environ.get("RD_LOG_FILE", "detector.log")
ACTIONS_LOG = os.environ.get("RD_ACTIONS_LOG", "actions.log")
VT_API_KEY = os.environ.get("VT_API_KEY", "")       # optional
ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "") # optional

# baseline for file integrity monitoring (in-memory)
BASELINE_HASHES = {}

# MITRE ATT&CK Mapping Dictionary
MITRE_MAP = {
    "File Encryption": "T1486 – Data Encrypted for Impact",
    "Registry Persistence": "T1547 – Boot or Logon Autostart Execution",
    "Process Injection": "T1055 – Process Injection",
    "Network C2": "T1071 – Application Layer Protocol",
    "Privilege Escalation": "T1068 – Exploitation for Privilege Escalation",
    "Defense Evasion": "T1562 – Impair Defenses",
    "Data Exfiltration": "T1041 – Exfiltration Over C2 Channel"
}

# ensure actions log exists
if not os.path.exists(ACTIONS_LOG):
    open(ACTIONS_LOG, "a").close()

# ------------------ Streamlit Setup ------------------
st.set_page_config(page_title="Enterprise SOC Dashboard", layout="wide", initial_sidebar_state="expanded")
st.title("🛡️ Enterprise SOC — Ransomware Detection Dashboard")

# Sidebar: dark toggle, refresh interval (display only)
if "dark" not in st.session_state:
    st.session_state.dark = True

with st.sidebar:
    st.session_state.dark = st.checkbox("Dark mode", value=st.session_state.dark)
    refresh_rate = st.slider("Refresh interval (sec, display-only)", min_value=2, max_value=30, value=6)
    st.markdown("---")
    st.markdown("**Action logs**")
    if st.button("View last actions"):
        st.text(open(ACTIONS_LOG, "r", encoding="utf-8", errors="ignore").read()[-5000:])

# inject theme CSS if dark
if st.session_state.dark:
    st.markdown(
        """
        <style>
        .stApp { background: #0b0f14; color: #dbe7ff; }
        .big-card { background:#0e1620; border-radius:10px; padding:12px; }
        .monospace { font-family: monospace; }
        </style>
        """,
        unsafe_allow_html=True,
    )

# ------------------ Utilities ------------------
LOG_COLUMNS = ["timestamp", "level", "message"]

def safe_read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.readlines()

def load_logs():
    """Robust loader: returns DataFrame with timestamp (datetime or NaT), level (upper), message."""
    lines = safe_read_lines(LOG_FILE)
    rows = []
    for L in lines:
        Ls = L.strip()
        if not Ls:
            continue
        parts = Ls.split(" ", 3)
        if len(parts) >= 4:
            ts = f"{parts[0]} {parts[1]}"
            try:
                tsdt = pd.to_datetime(ts)
            except Exception:
                tsdt = pd.NaT
            lvl = parts[2].upper()
            msg = parts[3]
            rows.append({"timestamp": tsdt, "level": lvl, "message": msg})
        else:
            # fallback: unknown format
            rows.append({"timestamp": pd.NaT, "level": "INFO", "message": Ls})
    df = pd.DataFrame(rows, columns=LOG_COLUMNS)
    return df

def extract_ips(text):
    ip_re = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
    return list(set(ip_re.findall(str(text))))

def geoip_lookup(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,lat,lon,query", timeout=4)
        j = r.json()
        if j.get("status") == "success":
            return {"ip": j.get("query"), "country": j.get("country"), "lat": j.get("lat"), "lon": j.get("lon")}
    except Exception:
        return None
    return None

def vt_malicious_count(ip):
    if not VT_API_KEY:
        return None
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        r = requests.get(url, headers={"x-apikey": VT_API_KEY}, timeout=8)
        if r.status_code == 200:
            j = r.json()
            return j["data"]["attributes"]["last_analysis_stats"].get("malicious", 0)
    except Exception:
        return None
    return None

def compute_risk_score(df_host):
    score = 0
    if df_host is None or df_host.empty:
        return 0
    msg_text = " ".join(df_host["message"].astype(str).tolist())
    if re.search(r"registry|runkey|persist", msg_text, re.I):
        score += 10
    if re.search(r"vssadmin|shadowcopy|wmic|cipher", msg_text, re.I):
        score += 15
    if re.search(r"encrypt|encrypted|\.locked|\.crypt|ransom", msg_text, re.I):
        score += 30
    times = df_host["timestamp"].dropna().sort_values()
    if len(times) >= 20:
        window = times.max() - times.min()
        if window <= pd.Timedelta(seconds=30):
            score += 20
    return min(100, score)

def incident_graph_from_df(df_events, max_nodes=80):
    G = nx.Graph()
    for idx, row in df_events.iterrows():
        if idx > max_nodes:
            break
        text = str(row["message"])
        pids = re.findall(r"\bpid[:= ]?(\d{2,6})\b", text, re.I)
        ips = extract_ips(text)
        files = re.findall(r"[A-Za-z]:\\\\[^\\\s<>|]+(?:\\[^\\\s<>|]+)*", text)
        exes = re.findall(r"\b[\w\-]+\.(?:exe|dll|ps1|bat)\b", text, re.I)
        regkeys = re.findall(r"(HKLM|HKCU)[\\][\w\\]+", text)
        entities = []
        entities += [f"PID:{p}" for p in pids]
        entities += [f"IP:{i}" for i in ips]
        entities += [f"FILE:{f}" for f in files]
        entities += [f"PROC:{e.lower()}" for e in exes]
        entities += [f"REG:{r}" for r in regkeys]
        for e in entities:
            if not G.has_node(e):
                G.add_node(e)
        for i in range(len(entities)):
            for j in range(i+1, len(entities)):
                a = entities[i]; b = entities[j]
                if a != b:
                    if G.has_edge(a,b):
                        G[a][b]["weight"] += 1
                    else:
                        G.add_edge(a,b,weight=1)
    return G

def draw_nx_graph(G):
    if G.number_of_nodes() == 0:
        return None
    H = G.copy()
    pos = nx.spring_layout(H, k=0.5, iterations=30, seed=7)
    edge_x, edge_y = [], []
    for edge in H.edges():
        x0, y0 = pos[edge[0]]
        x1, y1 = pos[edge[1]]
        edge_x += [x0, x1, None]; edge_y += [y0, y1, None]
    edge_trace = go.Scatter(x=edge_x, y=edge_y, line=dict(width=0.5, color="#888"), hoverinfo="none", mode="lines")
    node_x, node_y, node_text, sizes = [], [], [], []
    for node in H.nodes():
        x, y = pos[node]
        node_x.append(x); node_y.append(y); node_text.append(node)
        sizes.append(min(30, 5 + 3 * H.degree(node)))
    node_trace = go.Scatter(
        x=node_x, y=node_y, mode="markers+text", hoverinfo="text", textposition="top center",
        marker=dict(showscale=False, color="#FF4136", size=sizes, line_width=1),
        text=[n for n in H.nodes()], hovertext=node_text
    )
    fig = go.Figure(data=[edge_trace, node_trace],
                    layout=go.Layout(title="Incident Graph (co-occurrence)", showlegend=False, hovermode="closest",
                                     margin=dict(b=20,l=5,r=5,t=40)))
    return fig

def write_action(action_type, details):
    ts = datetime.utcnow().isoformat() + "Z"
    line = json.dumps({"ts": ts, "action": action_type, "details": details}) + "\n"
    with open(ACTIONS_LOG, "a", encoding="utf-8") as f:
        f.write(line)

# ------------------ Load Data ------------------
df = load_logs()
if df.empty:
    st.info("No logs yet — detector.log is empty or missing. Tabs will show placeholders.")
else:
    # ensure timestamp column is datetime
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

# recent window (24h)
now = pd.Timestamp.now()
last_24h = now - pd.Timedelta(hours=24)
df_recent = df[df["timestamp"].notna() & (df["timestamp"] >= last_24h)] if not df.empty else pd.DataFrame(columns=LOG_COLUMNS)

# compute risk & critical count
risk_score = compute_risk_score(df_recent) if not df_recent.empty else 0
num_crit = int((df_recent["level"] == "CRITICAL").sum() if not df_recent.empty else 0)

# header banners
if num_crit:
    st.markdown(
        f"<div style='padding:10px;border-radius:8px;background:#7f0000;color:white'><b>⚠️ {num_crit} CRITICAL alerts in last 24h — investigate immediately</b></div>",
        unsafe_allow_html=True
    )

# risk gauge
gcol1, gcol2 = st.columns([1,3])
with gcol1:
    fig_gauge = go.Figure(go.Indicator(
        mode="gauge+number",
        value=risk_score,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': "Host Risk Score"},
        gauge={'axis': {'range': [0,100]},
               'bar': {'color': "red" if risk_score>70 else "orange" if risk_score>40 else "green"}}))
    st.plotly_chart(fig_gauge, use_container_width=True)
with gcol2:
    st.markdown("### Summary")
    st.write(f"- Events in last 24h: **{len(df_recent)}**")
    st.write(f"- Risk score: **{risk_score}/100**")

# ------------------ Tabs ------------------
tabs = st.tabs(["Overview","Alerts","Incident Graph","Attack Map","MITRE Matrix","Network","Processes","Timeline","File Integrity","SOAR"])

# Overview
with tabs[0]:
    st.subheader("Overview — Key Metrics & Visuals")
    st.metric("Total Events (all time)", len(df))
    st.metric("Criticals (24h)", num_crit)
    if df.empty:
        st.warning("No logs available — nothing to visualize.")
    else:
        # severity histogram
        lvl_counts = df["level"].value_counts().reset_index()
        lvl_counts.columns = ["level","count"]
        fig = px.bar(lvl_counts, x="level", y="count", title="Events by Severity")
        st.plotly_chart(fig, use_container_width=True)

        # event type pie
        def classify(m):
            m = str(m).lower()
            if "registry" in m: return "Registry"
            if "pid" in m or ".exe" in m: return "Process"
            if re.search(r"(?:\d{1,3}\.){3}\d{1,3}", m): return "Network"
            return "File/Other"
        df["evt_type"] = df["message"].apply(classify)
        type_counts = df["evt_type"].value_counts().reset_index()
        type_counts.columns = ["type","count"]
        fig2 = px.pie(type_counts, names="type", values="count", title="Event Type Distribution")
        st.plotly_chart(fig2, use_container_width=True)

        # time heatmap (date x hour)
        df_time = df.dropna(subset=["timestamp"]).copy()
        if not df_time.empty:
            df_time["date"] = df_time["timestamp"].dt.date
            df_time["hour"] = df_time["timestamp"].dt.hour
            pivot = df_time.pivot_table(index="date", columns="hour", values="message", aggfunc="count").fillna(0)
            fig_heat = px.imshow(pivot, aspect="auto", title="Event Heatmap (date vs hour)")
            st.plotly_chart(fig_heat, use_container_width=True)

# Alerts
with tabs[1]:
    st.subheader("Alerts")
    if df.empty:
        st.info("No alerts.")
    else:
        df_show = df.sort_values("timestamp", ascending=False).head(200)
        if "evt_type" not in df_show:
            df_show["evt_type"] = df_show["message"].apply(lambda m: "Network" if extract_ips(m) else "Other")
        st.dataframe(df_show, use_container_width=True)
        st.download_button("Export Alerts CSV", df_show.to_csv(index=False), "alerts.csv")

# Incident Graph
with tabs[2]:
    st.subheader("Incident Graph (co-occurrence)")
    if df_recent.empty:
        st.info("No recent warning/critical events to build graph.")
    else:
        build_df = df_recent[df_recent["level"].isin(["CRITICAL","WARNING"])]
        G = incident_graph_from_df(build_df)
        fig_graph = draw_nx_graph(G)
        if fig_graph:
            st.plotly_chart(fig_graph, use_container_width=True)
        else:
            st.info("No graphable entities found in recent events.")

# Attack Map
with tabs[3]:
    st.subheader("Attack Map + Top Sources")
    if df.empty:
        st.info("No IP data available.")
    else:
        ips = sorted(set(sum([extract_ips(m) for m in df["message"].astype(str)], [])))
        geo_points = []
        for ip in ips[:80]:
            g = geoip_lookup(ip)
            if g:
                geo_points.append(g)
        if geo_points:
            map_df = pd.DataFrame(geo_points)
            view = pdk.ViewState(latitude=20, longitude=0, zoom=1.3)
            heat_layer = pdk.Layer("HeatmapLayer", data=map_df, get_position="[lon, lat]", radiusPixels=60)
            scatter = pdk.Layer("ScatterplotLayer", data=map_df, get_position="[lon, lat]", get_radius=200000, pickable=True)
            st.pydeck_chart(pdk.Deck(layers=[heat_layer, scatter], initial_view_state=view))
            st.dataframe(map_df, use_container_width=True)
            # top countries
            top_ctry = map_df["country"].value_counts().reset_index().rename(columns={"index":"country","country":"count"})
            st.plotly_chart(px.bar(top_ctry.head(10), x="country", y="count", title="Top Source Countries"), use_container_width=True)
        else:
            st.info("No geolocatable IPs found or external API unavailable.")

# MITRE Matrix
with tabs[4]:
    st.subheader("MITRE ATT&CK Matrix (simple mapping)")
    if df.empty:
        st.info("No events to map.")
    else:
        mapping_hits = {}
        for k,v in MITRE_MAP.items():
            cnt = df["message"].str.contains(k.split()[0], case=False, na=False).sum()
            mapping_hits[v] = int(cnt)
        mm = pd.DataFrame(list(mapping_hits.items()), columns=["technique","count"])
        if mm["count"].sum() > 0:
            st.plotly_chart(px.bar(mm, x="technique", y="count", title="Mapped MITRE Techniques (hits)"), use_container_width=True)
        else:
            st.info("No MITRE-mapped events found in recent logs.")

# Network
with tabs[5]:
    st.subheader("Active Network Connections")
    try:
        conns = psutil.net_connections(kind="inet")
        rows = []
        for c in conns:
            try:
                l = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                r = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
                rows.append({"local": l, "remote": r, "status": c.status})
            except Exception:
                continue
        net_df = pd.DataFrame(rows)
        if net_df.empty:
            st.info("No active network connections to show.")
        else:
            st.dataframe(net_df.head(500), use_container_width=True)
    except Exception as e:
        st.error("Unable to enumerate network connections: " + str(e))

# Processes (UEBA)
with tabs[6]:
    st.subheader("Processes & UEBA")
    try:
        procs = []
        for p in psutil.process_iter(["pid","name","cpu_percent","memory_percent"]):
            procs.append(p.info)
        proc_df = pd.DataFrame(procs).sort_values("cpu_percent", ascending=False).head(200)
        st.dataframe(proc_df, use_container_width=True)
    except Exception as e:
        st.error("Unable to list processes: " + str(e))

    st.markdown("### Process-related event anomaly detection (simple)")
    proc_events = df[df["message"].str.contains("pid|process|exe|dll|powershell", case=False, na=False)] if not df.empty else pd.DataFrame()
    if len(proc_events) > 5:
        per_min = proc_events.groupby(proc_events["timestamp"].dt.floor("min")).size().reset_index(name="count")
        iso = IsolationForest(contamination=0.1, random_state=7)
        per_min["pred"] = iso.fit_predict(per_min[["count"]])
        per_min["label"] = per_min["pred"].map({1:"normal", -1:"anomaly"})
        st.plotly_chart(px.scatter(per_min, x="timestamp", y="count", color="label", title="Process-related event rate"), use_container_width=True)
    else:
        st.info("Not enough process-related events for UEBA.")

# Timeline
with tabs[7]:
    st.subheader("Interactive Timeline")
    if df.empty:
        st.info("No events.")
    else:
        df_t = df.dropna(subset=["timestamp"]).copy()
        if df_t.empty:
            st.info("No valid timestamps to show.")
        else:
            df_t["end"] = df_t["timestamp"] + pd.Timedelta(seconds=2)
            fig_t = px.timeline(df_t, x_start="timestamp", x_end="end", y=df_t["level"], color="level", hover_data=["message"])
            fig_t.update_yaxes(autorange="reversed")
            st.plotly_chart(fig_t, use_container_width=True)

# File Integrity
with tabs[8]:
    st.subheader("File Integrity Monitoring (FIM)")
    watch_paths_input = st.text_area("Paths to monitor (newline separated)", "detector.log")
    watch_paths = [p.strip() for p in watch_paths_input.splitlines() if p.strip()]
    if st.button("Scan FIM now"):
        changed = []
        for p in watch_paths:
            if os.path.isfile(p):
                try:
                    h = hashlib.sha256(open(p,"rb").read()).hexdigest()
                except Exception:
                    h = None
                if not h:
                    continue
                prev = BASELINE_HASHES.get(p)
                if prev is None:
                    BASELINE_HASHES[p] = h
                elif prev != h:
                    changed.append((p, prev, h))
                    BASELINE_HASHES[p] = h
        if changed:
            st.error("File integrity changes detected:")
            for p, old, new in changed:
                st.write(f"- **{p}** changed: {old} -> {new}")
        else:
            st.success("No changes detected.")

# SOAR
with tabs[9]:
    st.subheader("SOAR — Simulated One-Click Actions")
    st.markdown("**Important:** simulated actions only (write to actions.log).")
    crits = df[df["level"]=="CRITICAL"] if not df.empty else pd.DataFrame()
    choice_msg = st.selectbox("Choose an event to act on (latest criticals)", options=crits["message"].tolist() if not crits.empty else ["No criticals"])
    col1, col2, col3 = st.columns(3)
    with col1:
        if st.button("Kill process (simulate)"):
            pid_search = re.search(r"\bpid[:= ]?(\d{2,6})\b", choice_msg or "", re.I)
            pid = pid_search.group(1) if pid_search else None
            write_action("kill_process", {"target_event": choice_msg, "pid": pid})
            st.success(f"Simulated kill process recorded (pid={pid})")
    with col2:
        if st.button("Block IP (simulate)"):
            ips = extract_ips(choice_msg or "")
            ip = ips[0] if ips else None
            write_action("block_ip", {"target_event": choice_msg, "ip": ip})
            st.success(f"Simulated block IP recorded (ip={ip})")
    with col3:
        if st.button("Quarantine file (simulate)"):
            fp = re.search(r"[A-Za-z]:\\\\[^\s]+", choice_msg or "")
            fp = fp.group(0) if fp else None
            write_action("quarantine_file", {"target_event": choice_msg, "file": fp})
            st.success(f"Simulated quarantine recorded (file={fp})")

# Footer timestamp (no automatic rerun to avoid infinite loops)
st.markdown("---")
st.caption(f"Dashboard refreshed at: {datetime.utcnow().isoformat()}Z")

# ***************
# Notes / Next steps
# ***************
# - If you want safe auto-refresh: uncomment the following (requires streamlit >=1.10):
#     from streamlit.runtime.scriptrunner import get_script_run_ctx
#     from streamlit_autorefresh import st_autorefresh  # pip install streamlit-autorefresh
#     st_autorefresh(interval=refresh_rate * 1000, key="autorefresh")
#
# - Avoid using time.sleep(...) + st.rerun() loops — they commonly cause runaway reruns or compatibility errors.
#
# - If you'd like, I can produce a small sample 'detector.log' with a variety of well-formed lines
#   so the dashboard shows data immediately. Tell me and I'll generate it for you.
