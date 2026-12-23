"""Classify flows with my trained model and explain each alert."""
import os

import joblib
import numpy as np
import pandas as pd

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load_bundle():
    return joblib.load(os.path.join(ROOT, "models", "best_model.joblib"))


def classify(frame):
    """frame: DataFrame with the training feature columns.

    Returns a DataFrame with the predicted class and, for alerts, the
    top SHAP reasons when the winning model is a tree model.
    """
    bundle = load_bundle()
    model, features, classes = bundle["model"], bundle["features"], bundle["classes"]
    X = frame.reindex(columns=features).fillna(0).astype("float32")
    pred = model.predict(X)
    out = pd.DataFrame({"predicted": [classes[i] for i in pred]})
    out["alert"] = out["predicted"] != "BENIGN"
    out["reasons"] = ""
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
            if not out.loc[row, "alert"]:
                continue
            contrib = stacked[row, :, pred[row]]
            best = np.argsort(np.abs(contrib))[::-1][:3]
            out.loc[row, "reasons"] = "; ".join(
                f"{features[i]} = {X.iloc[row, i]:.4g} (push {contrib[i]:+.3f})"
                for i in best)
    return out


if __name__ == "__main__":
    demo = pd.read_csv(os.path.join(ROOT, "results", "demo_flows.csv"))
    result = classify(demo)
    result["actual"] = demo["Actual"].values
    print(result.head(20).to_string())
    print("\nAlerts:", int(result["alert"].sum()), "of", len(result))
