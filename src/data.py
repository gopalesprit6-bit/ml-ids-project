"""Data loading and cleaning for my ML intrusion detection project.

I use the CICIDS2017 MachineLearningCSV files. Each row is one network
flow (one connection summarised by CICFlowMeter) and the last column,
Label, says BENIGN or the name of the attack.
"""
import glob
import os

import numpy as np
import pandas as pd

RAW_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "raw", "MachineLearningCVE")

# I group the 14 attack labels into families. A few labels (Heartbleed: 11
# rows, SQL Injection: 21, Infiltration: 36) are far too small to learn as
# their own class, so I keep them visible inside a family instead of
# pretending a model can learn them separately.
FAMILIES = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Bot": "Bot",
    "Infiltration": "Other Attack",
    "Heartbleed": "Other Attack",
}


def family_of(label):
    label = str(label).strip()
    if label.startswith("Web Attack"):
        # The web-attack labels contain a broken dash character in the CSV,
        # so I match on the prefix instead of the full string.
        if "Brute" in label:
            return "Brute Force"
        return "Web Attack"
    return FAMILIES.get(label, "Other Attack")


def load_raw(raw_dir=RAW_DIR):
    files = sorted(glob.glob(os.path.join(raw_dir, "*.csv")))
    if not files:
        raise FileNotFoundError(
            f"No CSV files found in {raw_dir}. Run python src/download_data.py first."
        )
    frames = []
    for path in files:
        frame = pd.read_csv(path, low_memory=False)
        frame.columns = [c.strip() for c in frame.columns]
        frames.append(frame)
        print(f"loaded {os.path.basename(path)}: {len(frame)} rows")
    return pd.concat(frames, ignore_index=True)


def clean(df):
    """Clean the flows and return (features, family label, raw label, report)."""
    report = {"rows_in": int(len(df))}
    df = df.copy()
    df["Label"] = df["Label"].astype(str).str.strip()
    df["Family"] = df["Label"].map(family_of)

    feature_cols = [c for c in df.columns if c not in ("Label", "Family")]
    # Destination Port is kept: it is a real traffic property, not an
    # identifier of a person. There are no IP addresses in these CSVs.
    for col in feature_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)

    report["rows_with_missing"] = int(df[feature_cols].isna().any(axis=1).sum())
    df = df.dropna(subset=feature_cols)

    before = len(df)
    df = df.drop_duplicates(subset=feature_cols + ["Label"])
    report["duplicates_removed"] = int(before - len(df))

    # Constant columns carry no information and only slow training down.
    constant = [c for c in feature_cols if df[c].nunique() <= 1]
    report["constant_columns_removed"] = constant
    feature_cols = [c for c in feature_cols if c not in constant]

    report["rows_out"] = int(len(df))
    report["features"] = feature_cols
    report["family_counts"] = df["Family"].value_counts().to_dict()
    report["label_counts"] = df["Label"].value_counts().to_dict()
    X = df[feature_cols].astype("float32")
    return X, df["Family"], df["Label"], report


def sample_for_training(X, y, cap_benign=250_000, cap_attack=80_000, seed=42):
    """Cap the biggest classes so training fits on my laptop.

    BENIGN alone is 2.27 million rows. Training on all of it would mostly
    teach the model that everything is benign. I cap BENIGN and the three
    huge attack families, keep every row of the smaller families, and I
    say this clearly in my report. The test set comes from this same
    sampled pool, split before any model sees it.
    """
    rng = np.random.default_rng(seed)
    keep = []
    y_values = y.to_numpy()
    for cls in sorted(set(y_values)):
        idx = np.where(y_values == cls)[0]
        cap = cap_benign if cls == "BENIGN" else cap_attack
        if len(idx) > cap:
            idx = rng.choice(idx, size=cap, replace=False)
        keep.append(idx)
    keep = np.sort(np.concatenate(keep))
    return X.iloc[keep].reset_index(drop=True), y.iloc[keep].reset_index(drop=True)
