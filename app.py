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
    "I built this system to learn attack patterns from network flows "
    "instead of matching fixed signatures. Every alert below shows the "
    "features that pushed my model to raise it (SHAP reasons)."
)

bundle = load_bundle()
st.sidebar.header("My model")
st.sidebar.write(f"**Winning model:** {bundle['model_name']}")
st.sidebar.write(f"**Features used:** {len(bundle['features'])}")
st.sidebar.write("**Classes:** " + ", ".join(bundle["classes"]))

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
    col1, col2, col3 = st.columns(3)
    col1.metric("Flows checked", len(result))
    col2.metric("Alerts raised", len(alerts))
    col3.metric("Benign", len(result) - len(alerts))
    st.subheader("Alerts with reasons")
    if len(alerts):
        st.dataframe(alerts, use_container_width=True)
    else:
        st.success("No alerts in this batch.")
    st.subheader("All predictions")
    st.dataframe(result, use_container_width=True)
