"""My dashboard: alerts with reasons.

Run it with:  streamlit run app.py

It replays held-out test flows (results/demo_flows.csv) through my
trained model, or classifies a CSV of flows that you upload. For live
traffic on my own test network, I capture with Wireshark/CICFlowMeter,
export flows to CSV in the same format, and upload that file here -
see docs/LIVE_CAPTURE.md. I never capture other people's traffic.
"""
import os

import pandas as pd
import streamlit as st

from src.predict import classify, load_bundle

ROOT = os.path.dirname(os.path.abspath(__file__))

st.set_page_config(page_title="My ML Intrusion Detection System", layout="wide")
st.title("ML-Based Network Intrusion Detection System")
st.write(
    "I built this system with two guards. My XGBoost classifier names "
    "known attack families and explains each alert with SHAP reasons. "
    "My anomaly guard learned only normal traffic, so a flow that looks "
    "abnormal is flagged as suspicious - a possible unseen attack - "
    "even when the classifier calls it benign. I added the second "
    "guard after my unseen-attack test showed the classifier alone "
    "misses new attacks."
)

bundle = load_bundle()
st.sidebar.header("My model")
st.sidebar.write(f"**Winning model:** {bundle['model_name']}")
st.sidebar.write(f"**Features used:** {len(bundle['features'])}")
st.sidebar.write("**Classes:** " + ", ".join(bundle["classes"]))
st.sidebar.write("**Stage 2:** anomaly guard (benign-only training)")

source = st.radio(
    "Flows to check",
    ["Replay my held-out test flows", "Upload a flow CSV"],
)
frame = None
if source.startswith("Replay"):
    path = os.path.join(ROOT, "results", "demo_flows.csv")
    if os.path.exists(path):
        frame = pd.read_csv(path)
    else:
        st.warning("results/demo_flows.csv is missing. Run python src/train.py first.")
else:
    uploaded = st.file_uploader("Flow CSV (CICFlowMeter format)", type="csv")
    if uploaded is not None:
        frame = pd.read_csv(uploaded)
        frame.columns = [c.strip() for c in frame.columns]

if frame is not None:
    count = st.slider("How many flows", 10, min(500, len(frame)), 100)
    sample = frame.head(count)
    result = classify(sample)
    if "Actual" in sample.columns:
        result["actual"] = sample["Actual"].values
    alerts = result[result["alert"]]
    suspicious = result[result["suspicious"]]
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Flows checked", len(result))
    col2.metric("Known-attack alerts (stage 1)",
                int((result["stage"].str.startswith("1")).sum()))
    col3.metric("Suspicious, possible unseen (stage 2)", len(suspicious))
    col4.metric("Benign", len(result) - len(alerts))
    st.subheader("Suspicious flows - possible unseen attacks (stage 2)")
    if len(suspicious):
        st.dataframe(suspicious, use_container_width=True)
    else:
        st.success("No suspicious flows in this batch.")
    st.subheader("All alerts with reasons")
    if len(alerts):
        st.dataframe(alerts, use_container_width=True)
    else:
        st.success("No alerts in this batch.")
    st.subheader("All predictions")
    st.dataframe(result, use_container_width=True)
