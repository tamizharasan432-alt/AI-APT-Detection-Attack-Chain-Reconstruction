from pathlib import Path
from collections import defaultdict
import pandas as pd
import streamlit as st
try:
    from streamlit_autorefresh import st_autorefresh
except Exception:
    st_autorefresh = None

from src.detection_engine.model_loader import ModelLoader
from src.detection_engine.detector import AIDetectionEngine
from src.correlation_engine.graph_builder import GraphCorrelationEngine
from src.chain_reconstruction.attack_path import AttackChainReconstructor
from src.risk_scoring.scorer import SystemRiskScorer
from src.alert_manager.alerts import IncidentAlertManager
from src.features.feature_engineering import build_windows_for_entity
from src.ingestion.live_monitor import LiveTelemetryMonitor

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="AI-Based APT Detection System", page_icon="🛡️", layout="wide")

if "live_monitor" not in st.session_state:
    st.session_state.live_monitor = LiveTelemetryMonitor()
monitor: LiveTelemetryMonitor = st.session_state.live_monitor

st.title("🛡️ AI-Based APT Detection & Attack Chain Reconstruction")
st.caption("AI/ML detection • multi-source correlation • lateral movement • attack-chain reconstruction")

st.sidebar.header("Detection Controls")
mode = st.sidebar.radio("Operating Mode", ["🔴 LIVE MODE", "🟡 DATASET DEMO"], index=0)
threshold = st.sidebar.slider("Detection Threshold", 0.05, 0.95, 0.50, 0.05)

if mode == "🔴 LIVE MODE":
    st.sidebar.success("🔴 LIVE MODE\nCapturing local network metadata and endpoint telemetry. Windows Security authentication events are also monitored when access is available.")
    b1, b2 = st.sidebar.columns(2)
    if b1.button("▶ Start", use_container_width=True):
        ok, msg = monitor.start()
        if ok:
            st.sidebar.success(msg)
        else:
            st.sidebar.error(msg)
    if b2.button("■ Stop", use_container_width=True):
        ok, msg = monitor.stop()
        st.sidebar.info(msg)
    st.sidebar.caption(f"Status: {'RUNNING' if monitor.running else 'STOPPED'}")
    st.sidebar.caption("No packet payloads are stored; only metadata required for detection is retained in memory.")
    refresh_count = st_autorefresh(interval=3000, limit=100000, key="apt_live_refresh") if st_autorefresh else 0
else:
    st.sidebar.info("🟡 DATASET DEMO\nUses the packaged sample data for reproducible PDF Day 1–6 demonstration.")
    refresh_count = 0

model_path = ROOT / "models" / "trained_model.joblib"
metadata_path = ROOT / "models" / "model_metadata.json"
csv_path = ROOT / "data" / "processed" / "windowed_features.csv"
parquet_path = ROOT / "data" / "processed" / "windowed_features.parquet"

model = ModelLoader.load_model(str(model_path))
features = ModelLoader.get_required_features(model, str(metadata_path))
ok, message = ModelLoader.validate_compatibility(model, features)
if not ok:
    st.error(f"Model compatibility check failed: {message}")
    st.stop()

detector = AIDetectionEngine(model, features, threshold=threshold)

if mode == "🔴 LIVE MODE":
    live_events = monitor.snapshot()
    if live_events:
        users = defaultdict(list)
        for event in live_events:
            user = event.username or monitor.current_user
            users[user].append(event)
        all_network = [e for e in live_events if e.event_source == "network"]
        window_rows = []
        for user, events in users.items():
            windows = build_windows_for_entity(
                str(user), events, window_size=3600, step=1800, all_network_events=all_network
            )
            window_rows.extend(w.to_dict() for w in windows)
        df = pd.DataFrame(window_rows)
        source_label = f"LIVE telemetry buffer ({len(live_events)} events)"
    else:
        df = pd.DataFrame()
        source_label = "LIVE telemetry buffer (waiting for events)"
else:
    if parquet_path.exists():
        try:
            df = pd.read_parquet(parquet_path)
        except Exception:
            df = pd.read_csv(csv_path)
    else:
        df = pd.read_csv(csv_path)
    source_label = "Packaged sample dataset"

if df.empty:
    detections = []
    graph = GraphCorrelationEngine().build_graph([])
    chains = []
    system_risk = {"overall_risk_score": 0.0, "risk_level": "LOW"}
    alerts = []
else:
    detections = detector.detect_batch(df)
    graph = GraphCorrelationEngine().build_graph(detections)
    chains = AttackChainReconstructor(graph).reconstruct_chains()
    system_risk = SystemRiskScorer().calculate_system_risk(detections, chains)
    alerts = IncidentAlertManager().generate_alerts(system_risk, chains)
flagged = [d for d in detections if d.prediction == "MALICIOUS"]

if mode == "🔴 LIVE MODE" and not monitor.running:
    st.warning("Live mode is selected but capture is stopped. Click ▶ Start in the sidebar.")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Windows Analyzed", len(df))
c2.metric("Flagged Detections", len(flagged))
c3.metric("Threat Score", f"{system_risk['overall_risk_score']:.1f}/100", system_risk['risk_level'])
c4.metric("Incident Alerts", len(alerts))

st.caption(f"Source: {source_label}")
st.markdown("---")
t1, t2, t3, t4 = st.tabs(["🚨 SOC Alerts", "🔗 Attack Chains", "📊 Detection Results", "🌐 Correlation Graph"])

with t1:
    if not alerts:
        st.success("No Medium-or-higher correlated incident alerts at this threshold.")
    for a in alerts:
        with st.expander(f"[{a['severity']}] {a['title']}", expanded=True):
            st.write(f"**Risk:** {a['risk_score']}/100  |  **Confidence:** {a['confidence']:.2f}")
            st.write(f"**Entities:** {', '.join(map(str, a['affected_entities']))}")
            st.write(f"**Hosts:** {', '.join(map(str, a['affected_hosts']))}")
            st.write(f"**Stages:** {', '.join(a['attack_stages'])}")
            st.write(f"**Recommended action:** {a['recommended_action']}")

with t2:
    if chains:
        for chain in chains:
            st.subheader(f"{chain['chain_id']} — {chain['risk_band']} ({chain['risk_score']}/100)")
            st.write(f"Hosts: {', '.join(chain['hosts_touched'])}")
            st.write(f"Stages: {' → '.join(chain['stage_progression'])}")
            st.write(f"Correlation confidence: {chain['correlation_confidence']:.2f}")
            st.dataframe(pd.DataFrame(chain['timeline']), width="stretch")
    else:
        st.info("No correlated attack chain reconstructed yet.")

with t3:
    if detections:
        st.dataframe(pd.DataFrame([d.to_dict() for d in detections]), width="stretch")
    else:
        st.info("No detection windows available yet.")
    if mode == "🔴 LIVE MODE":
        live_events = monitor.snapshot()
        if live_events:
            with st.expander(f"Live telemetry events ({len(live_events)})"):
                rows = [e.to_dict() for e in live_events[-250:]]
                st.dataframe(pd.DataFrame(rows), width="stretch")

with t4:
    st.write(f"Graph nodes: {graph.number_of_nodes()} | Graph edges: {graph.number_of_edges()}")
    if graph.number_of_edges():
        lines = ["graph G {"]
        for u, v, data in graph.edges(data=True):
            lu = str(graph.nodes[u].get("label", graph.nodes[u].get("entity", u))).replace('"', '')
            lv = str(graph.nodes[v].get("label", graph.nodes[v].get("entity", v))).replace('"', '')
            lines.append(f'  "{u}" [label="{lu}"]; "{v}" [label="{lv}"]; "{u}" -- "{v}" [label="{data.get("relation", "")}"];')
        lines.append("}")
        st.graphviz_chart("\n".join(lines))
    else:
        st.info("No correlated graph edges at the current threshold.")

st.caption(f"Refresh cycle: {refresh_count} • Model: {metadata_path.name} • Mode: {mode}")
