"""My three extra experiments: lightweight model, unseen attack, SHAP.

1. Lightweight: how few features can I keep before detection quality
   falls? Fewer features means a faster, smaller model.
2. Unseen attack: I hide one whole attack family during training and
   then test on it. A signature-based system cannot catch an attack it
   has never seen; I measure whether my model can.
3. SHAP: for the best model, which features pushed each alert, so an
   alert comes with reasons instead of just a label.
"""
import json
import os
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from xgboost import XGBClassifier

ROOT = os.path.join(os.path.dirname(__file__), "..")
RESULTS = os.path.join(ROOT, "results")
PLOTS = os.path.join(RESULTS, "plots")
SEED = 42


def load_split():
    data = np.load(os.path.join(RESULTS, "split.npz"), allow_pickle=True)
    return (data["X_train"], data["X_test"], data["y_train"], data["y_test"],
            list(data["features"]), list(data["classes"]))


def fresh_xgboost():
    return XGBClassifier(
        n_estimators=300, max_depth=8, learning_rate=0.1, subsample=0.9,
        colsample_bytree=0.8, tree_method="hist", random_state=SEED, n_jobs=4)


def scores(y_true, pred):
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, pred, average="macro", zero_division=0)
    return {"accuracy": accuracy_score(y_true, pred),
            "macro_precision": precision, "macro_recall": recall,
            "macro_f1": f1}


def lightweight(X_train, X_test, y_train, y_test, features):
    # Rank features once with a quick model, then retrain on the top-k.
    ranker = fresh_xgboost().fit(X_train, y_train)
    order = np.argsort(ranker.feature_importances_)[::-1]
    rows = []
    for k in [len(features), 30, 20, 15, 10]:
        cols = np.sort(order[:k])
        model = fresh_xgboost().fit(X_train[:, cols], y_train)
        start = time.perf_counter()
        pred = model.predict(X_test[:, cols])
        seconds = time.perf_counter() - start
        row = {"features": k, **scores(y_test, pred),
               "flows_per_second": len(X_test) / seconds}
        rows.append(row)
        print("lightweight", row)
    table = pd.DataFrame(rows)
    table.to_csv(os.path.join(RESULTS, "lightweight.csv"), index=False)
    with open(os.path.join(RESULTS, "lightweight_partial.json"), "w") as fh:
        json.dump(rows, fh, indent=2)
    top15 = [features[i] for i in order[:15]]
    fig, ax1 = plt.subplots(figsize=(7.5, 4.5))
    ax1.plot(table["features"], table["macro_f1"], marker="o", label="Macro F1")
    ax1.plot(table["features"], table["accuracy"], marker="s", label="Accuracy")
    ax1.set_xlabel("Number of features kept")
    ax1.set_ylabel("Score")
    ax1.set_ylim(0.85, 1.005)
    ax2 = ax1.twinx()
    ax2.bar(table["features"], table["flows_per_second"], alpha=0.25, width=2.2)
    ax2.set_ylabel("Prediction speed (flows/second)")
    ax1.set_title("Lightweight model: fewer features, quality and speed")
    ax1.legend(loc="lower left")
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS, "lightweight_tradeoff.png"), dpi=160)
    plt.close(fig)
    return rows, top15


def unseen_attack(X_train, X_test, y_train, y_test, classes, family):
    """Train without one attack family, then test only on that family."""
    held = classes.index(family)
    benign = classes.index("BENIGN")
    keep = y_train != held
    # XGBoost needs class labels 0..n-1 with no gaps, so I remap the
    # remaining labels for training and map predictions back afterwards.
    remaining = [c for c in range(len(classes)) if c != held]
    remap = {old: new for new, old in enumerate(remaining)}
    y_remapped = np.array([remap[v] for v in y_train[keep]])
    model = fresh_xgboost().fit(X_train[keep], y_remapped)
    mask = y_test == held
    pred = np.array([remaining[p] for p in model.predict(X_test[mask])])
    flagged = float((pred != benign).mean()) if mask.sum() else 0.0
    named = {}
    for cls in classes:
        named[cls] = int((pred == classes.index(cls)).sum())
    # Also check benign traffic is still mostly called benign.
    benign_pred = np.array([remaining[p] for p in
                            model.predict(X_test[y_test == benign])])
    benign_ok = float((benign_pred == benign).mean())
    result = {
        "held_out_family": family,
        "test_flows": int(mask.sum()),
        "flagged_as_attack_rate": flagged,
        "predicted_as": named,
        "benign_still_benign_rate": benign_ok,
    }
    print("unseen", result)
    return result


def shap_explanations(X_test, y_test, features, classes):
    import shap

    bundle = joblib.load(os.path.join(ROOT, "models", "best_model.joblib"))
    model = bundle["model"]
    # SHAP works on the tree model itself; if the winner were the scaled
    # logistic pipeline I would explain XGBoost instead and say so.
    if bundle["model_name"] not in ("XGBoost", "Random Forest", "Decision Tree"):
        model = joblib.load(os.path.join(ROOT, "models", "xgboost.joblib"))
        explained = "XGBoost"
    else:
        explained = bundle["model_name"]
    rng = np.random.default_rng(SEED)
    sample_idx = rng.choice(len(X_test), size=min(2000, len(X_test)),
                             replace=False)
    sample = X_test[sample_idx]
    explainer = shap.TreeExplainer(model)
    values = explainer.shap_values(sample)
    # Multiclass: values is a list per class, or a 3-D array in new SHAP.
    if isinstance(values, list):
        stacked = np.stack(values, axis=-1)
    else:
        stacked = np.asarray(values)
        if stacked.ndim == 3 and stacked.shape[1] == len(classes):
            stacked = np.transpose(stacked, (0, 2, 1))
    mean_abs = np.abs(stacked).mean(axis=(0, 2))
    order = np.argsort(mean_abs)[::-1]
    importance = pd.DataFrame({
        "feature": [features[i] for i in order],
        "mean_abs_shap": mean_abs[order],
    })
    importance.to_csv(os.path.join(RESULTS, "shap_importance.csv"), index=False)

    top = importance.head(15).iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 5.5))
    ax.barh(top["feature"], top["mean_abs_shap"])
    ax.set_xlabel("Mean |SHAP value| (average push on the decision)")
    ax.set_title(f"Why my {explained} model raises alerts - top features")
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS, "shap_global_importance.png"), dpi=160)
    plt.close(fig)

    # Per-alert reasons for a few real attack flows from the test set.
    pred = model.predict(sample)
    examples = []
    benign = classes.index("BENIGN")
    for pos in range(len(sample)):
        if pred[pos] == benign or len(examples) >= 10:
            continue
        contrib = stacked[pos, :, pred[pos]]
        best = np.argsort(np.abs(contrib))[::-1][:5]
        examples.append({
            "actual": classes[y_test[sample_idx[pos]]],
            "predicted": classes[pred[pos]],
            "top_reasons": [
                {"feature": features[i], "value": float(sample[pos, i]),
                 "shap": float(contrib[i])} for i in best
            ],
        })
    with open(os.path.join(RESULTS, "shap_examples.json"), "w") as fh:
        json.dump({"explained_model": explained, "examples": examples}, fh, indent=2)
    print(f"SHAP done for {explained}; top feature: {importance.iloc[0]['feature']}")
    return {"explained_model": explained,
            "top_features": importance.head(15).to_dict("records")}


def main():
    X_train, X_test, y_train, y_test, features, classes = load_split()
    light_rows, top15 = lightweight(X_train, X_test, y_train, y_test, features)
    unseen = [unseen_attack(X_train, X_test, y_train, y_test, classes, family)
              for family in ("Bot", "PortScan")]
    shap_info = shap_explanations(X_test, y_test, features, classes)
    with open(os.path.join(RESULTS, "experiments.json"), "w") as fh:
        json.dump({"lightweight": light_rows, "top15_features": top15,
                   "unseen_attack": unseen, "shap": shap_info},
                  fh, indent=2, default=str)
    print("Saved results/experiments.json")


if __name__ == "__main__":
    main()
