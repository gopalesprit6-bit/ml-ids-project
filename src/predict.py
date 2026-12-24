"""Classify flows with my two guards and explain each alert.

Stage 1 is my XGBoost classifier: it names known attack families.
Stage 2 is my anomaly guard, trained only on benign traffic: if a flow
looks abnormal even though the classifier called it benign, I raise a
"suspicious, possible unseen attack" alert. I added stage 2 after my
unseen-attack test showed the classifier alone misses new attacks.
"""
import os
import sys

import joblib
import numpy as np
import pandas as pd

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def load_bundle():
    return joblib.load(os.path.join(ROOT, "models", "best_model.joblib"))


def load_guard():
    path = os.path.join(ROOT, "models", "anomaly_detector.joblib")
    if not os.path.exists(path):
        return None
    # The guard class lives in src/anomaly.py; make it findable for
    # joblib however this file was started.
    import __main__
    from anomaly import AnomalyGuard
    __main__.AnomalyGuard = AnomalyGuard
    return joblib.load(path)["guard"]


def classify(frame):
    """frame: DataFrame with the training feature columns.

    Returns predictions from both guards: the named class, whether an
    alert fires, which stage fired it, and the reasons.
    """
    bundle = load_bundle()
    model, features, classes = bundle["model"], bundle["features"], bundle["classes"]
    X = frame.reindex(columns=features).fillna(0).astype("float32")
    pred = model.predict(X)
    out = pd.DataFrame({"predicted": [classes[i] for i in pred]})
    stage1 = out["predicted"] != "BENIGN"

    guard = load_guard()
    if guard is not None:
        scores = guard.scores(X.to_numpy())
        stage2 = scores > guard.threshold
    else:
        scores = np.zeros(len(X))
        stage2 = np.zeros(len(X), dtype=bool)
    # Open-set score: my classifier's probability entropy. A new
    # attack often fits no class cleanly, so the spread is wider
    # than on real normal traffic (see src/open_set.py).
    from open_set import ENTROPY_THRESHOLD, probability_entropy
    entropy = probability_entropy(model.predict_proba(X))
    out["entropy_score"] = np.round(entropy, 4)
    entropy_flag = entropy > ENTROPY_THRESHOLD
    out["anomaly_score"] = np.round(scores, 4)
    out["suspicious"] = (~stage1) & (stage2 | entropy_flag)
    out["alert"] = stage1 | out["suspicious"]
    out["stage"] = np.where(
        stage1, "1 - known attack (classifier)",
        np.where(out["suspicious"],
                 "2 - suspicious, possible unseen attack (anomaly guard)",
                 "benign"))
    out["reasons"] = ""

    # Stage 1 reasons: SHAP pushes for the named attack class.
    if bundle["model_name"] in ("XGBoost", "Random Forest", "Decision Tree"):
        import shap
        values = shap.TreeExplainer(model).shap_values(X.to_numpy())
        if isinstance(values, list):
            stacked = np.stack(values, axis=-1)
        else:
            stacked = np.asarray(values)
            if stacked.ndim == 3 and stacked.shape[1] == len(classes):
                stacked = np.transpose(stacked, (0, 2, 1))
        for row in range(len(X)):
            if not stage1.iloc[row]:
                continue
            contrib = stacked[row, :, pred[row]]
            best = np.argsort(np.abs(contrib))[::-1][:3]
            out.loc[row, "reasons"] = "; ".join(
                f"{features[i]} = {X.iloc[row, i]:.4g} (push {contrib[i]:+.3f})"
                for i in best)
    # Stage 2 reasons: features furthest from my normal traffic,
    # plus the entropy signal when that is what fired.
    values = X.to_numpy()
    for row in range(len(X)):
        if not out.loc[row, "suspicious"]:
            continue
        parts = []
        if entropy_flag[row]:
            parts.append(
                f"classifier uncertainty (entropy) = {entropy[row]:.4f} "
                f"above my {ENTROPY_THRESHOLD} threshold - this flow "
                f"fits no known class cleanly")
        if guard is not None and stage2[row]:
            parts.append(guard.reasons(values[row]))
        out.loc[row, "reasons"] = "; ".join(parts)
    return out


if __name__ == "__main__":
    demo = pd.read_csv(os.path.join(ROOT, "results", "demo_flows.csv"))
    result = classify(demo)
    result["actual"] = demo["Actual"].values
    print(result.head(20).to_string())
    print("\nAlerts:", int(result["alert"].sum()), "of", len(result),
          "| suspicious (stage 2):", int(result["suspicious"].sum()))
