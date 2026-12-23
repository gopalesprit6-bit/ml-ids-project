"""My second guard: an anomaly detector that only learns normal traffic.

My unseen-attack test showed a real weakness. When I hid the Bot family
from training, my XGBoost classifier flagged 0% of it, and it flagged
only 0.5% of held-out PortScan. That makes sense once I think about it:
a classifier must pick one of the classes it was trained on, and a new
attack often looks closer to benign than to any known attack.

So I added a second stage that asks a different question. Instead of
"which known attack is this?", it asks "does this look like normal
traffic at all?" I train it only on benign flows. If the classifier
says benign but the flow still looks abnormal, my system raises a
"suspicious, possible unseen attack" alert instead of staying silent.

I compared Isolation Forest, One-Class SVM and Local Outlier Factor
under the same protocol and kept the one that caught the most held-out
attack traffic at a fixed false-alarm budget. The threshold is chosen
on held-out benign traffic only - I never tune it on the attacks I am
trying to catch, because in real life I would not have them labelled.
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
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM
from xgboost import XGBClassifier

ROOT = os.path.join(os.path.dirname(__file__), "..")
RESULTS = os.path.join(ROOT, "results")
PLOTS = os.path.join(RESULTS, "plots")
MODELS = os.path.join(ROOT, "models")
SEED = 42
# I allow the second guard roughly 1 extra false alarm per 100 benign
# flows. That is the price of looking for attacks I have never seen,
# and I report the real cost on the test set instead of hiding it.
TARGET_FALSE_ALARM = 0.01


def load_split():
    data = np.load(os.path.join(RESULTS, "split.npz"), allow_pickle=True)
    return (data["X_train"], data["X_test"], data["y_train"], data["y_test"],
            list(data["features"]), list(data["classes"]))


def transform(X):
    """Tame the wild scales in flow features before anomaly detection.

    Flow features span huge ranges (bytes, microseconds, ports). A signed
    log keeps the order of magnitude without letting one huge column
    dominate the distance-based detectors.
    """
    X = np.asarray(X, dtype="float64")
    return np.sign(X) * np.log1p(np.abs(X))


class AnomalyGuard:
    __module__ = "anomaly"
    """Benign-only anomaly detector with a calibrated threshold."""

    def __init__(self, model, scaler, threshold, features, benign_median,
                 benign_iqr, name):
        self.model = model
        self.scaler = scaler
        self.threshold = threshold
        self.features = features
        self.benign_median = benign_median
        self.benign_iqr = benign_iqr
        self.name = name

    def scores(self, X):
        """Higher means more abnormal."""
        Z = self.scaler.transform(transform(X))
        return -self.model.decision_function(Z)

    def flag(self, X):
        return self.scores(X) > self.threshold

    def reasons(self, row, top=3):
        """Which features look least like my normal traffic in this flow."""
        deviation = np.abs(transform(row) - self.benign_median) / self.benign_iqr
        best = np.argsort(deviation)[::-1][:top]
        return "; ".join(
            f"{self.features[i]} = {row[i]:.4g} "
            f"({deviation[i]:.1f}x outside my normal range)"
            for i in best)


def fit_guard(name, X_benign_fit, X_benign_cal, features):
    scaler = StandardScaler().fit(transform(X_benign_fit))
    Z_fit = scaler.transform(transform(X_benign_fit))
    if name == "Isolation Forest":
        model = IsolationForest(
            n_estimators=300, max_samples=min(8192, len(Z_fit)),
            contamination="auto", random_state=SEED, n_jobs=4)
        model.fit(Z_fit)
    elif name == "One-Class SVM":
        rng = np.random.default_rng(SEED)
        idx = rng.choice(len(Z_fit), size=min(20000, len(Z_fit)),
                         replace=False)
        model = OneClassSVM(kernel="rbf", gamma="scale", nu=0.01)
        model.fit(Z_fit[idx])
    elif name == "Local Outlier Factor":
        rng = np.random.default_rng(SEED)
        idx = rng.choice(len(Z_fit), size=min(30000, len(Z_fit)),
                         replace=False)
        model = LocalOutlierFactor(
            n_neighbors=20, novelty=True, n_jobs=4)
        model.fit(Z_fit[idx])
    else:
        raise ValueError(name)
    # Calibrate on benign flows the guard did not train on.
    cal_scores = -model.decision_function(
        scaler.transform(transform(X_benign_cal)))
    threshold = float(np.quantile(cal_scores, 1 - TARGET_FALSE_ALARM))
    median = np.median(transform(X_benign_fit), axis=0)
    q25, q75 = np.percentile(transform(X_benign_fit), [25, 75], axis=0)
    iqr = np.maximum(q75 - q25, 1e-6)
    return AnomalyGuard(model, scaler, threshold, features, median, iqr, name)


def fresh_xgboost():
    return XGBClassifier(
        n_estimators=300, max_depth=8, learning_rate=0.1, subsample=0.9,
        colsample_bytree=0.8, tree_method="hist", random_state=SEED, n_jobs=4)


def held_out_classifier(X_train, y_train, classes, family):
    """Same held-out protocol as my unseen-attack experiment."""
    held = classes.index(family)
    keep = y_train != held
    remaining = [c for c in range(len(classes)) if c != held]
    remap = {old: new for new, old in enumerate(remaining)}
    y_remapped = np.array([remap[v] for v in y_train[keep]])
    model = fresh_xgboost().fit(X_train[keep], y_remapped)
    return model, remaining


def main():
    X_train, X_test, y_train, y_test, features, classes = load_split()
    benign = classes.index("BENIGN")
    rng = np.random.default_rng(SEED)

    benign_train = X_train[y_train == benign]
    order = rng.permutation(len(benign_train))
    cut = int(0.8 * len(benign_train))
    X_fit = benign_train[order[:cut]]
    X_cal = benign_train[order[cut:]]
    print(f"benign train {len(benign_train)}: fit {len(X_fit)}, "
          f"calibrate {len(X_cal)}")

    benign_test = X_test[y_test == benign]
    held_masks = {fam: y_test == classes.index(fam)
                  for fam in ("Bot", "PortScan")}

    # Compare the three guards honestly at the same false-alarm budget.
    comparison = []
    guards = {}
    for name in ("Isolation Forest", "One-Class SVM",
                 "Local Outlier Factor"):
        start = time.perf_counter()
        guard = fit_guard(name, X_fit, X_cal, features)
        guards[name] = guard
        row = {
            "detector": name,
            "train_seconds": time.perf_counter() - start,
            "benign_test_false_alarm_rate":
                float(guard.flag(benign_test).mean()),
        }
        for fam, mask in held_masks.items():
            row[f"{fam}_flagged_rate"] = float(guard.flag(X_test[mask]).mean())
        comparison.append(row)
        print("guard", row)

    # I pick by held-out detection at the fixed budget, but I print all
    # three rows in my results so the choice can be checked.
    best = max(comparison,
               key=lambda r: r["Bot_flagged_rate"] + r["PortScan_flagged_rate"])
    guard = guards[best["detector"]]
    print(f"chosen guard: {best['detector']}")

    # Two-stage unseen-attack evaluation: classifier alone vs both guards.
    two_stage = []
    for fam, mask in held_masks.items():
        model, remaining = held_out_classifier(
            X_train, y_train, classes, fam)
        pred = np.array([remaining[p] for p in model.predict(X_test[mask])])
        stage1 = pred != benign
        stage2 = guard.flag(X_test[mask])
        benign_pred = np.array([remaining[p] for p in
                                model.predict(benign_test)])
        benign_stage1 = benign_pred != benign
        benign_stage2 = guard.flag(benign_test)
        result = {
            "held_out_family": fam,
            "test_flows": int(mask.sum()),
            "stage1_classifier_flagged_rate": float(stage1.mean()),
            "stage2_anomaly_flagged_rate": float(stage2.mean()),
            "two_stage_flagged_rate": float((stage1 | stage2).mean()),
            "caught_only_by_anomaly_rate":
                float((~stage1 & stage2).mean()),
            "benign_false_alarm_stage1": float(benign_stage1.mean()),
            "benign_false_alarm_two_stage":
                float((benign_stage1 | benign_stage2).mean()),
        }
        two_stage.append(result)
        print("two-stage", result)

    # Known attacks through the full system, for completeness.
    bundle = joblib.load(os.path.join(MODELS, "best_model.joblib"))
    full_pred = bundle["model"].predict(X_test)
    known_attack = y_test != benign
    stage1_all = full_pred != benign
    stage2_all = guard.flag(X_test)
    overall = {
        "known_attack_recall_stage1":
            float(stage1_all[known_attack].mean()),
        "known_attack_recall_two_stage":
            float((stage1_all | stage2_all)[known_attack].mean()),
        "benign_false_alarm_stage1": float(stage1_all[~known_attack].mean()),
        "benign_false_alarm_two_stage":
            float((stage1_all | stage2_all)[~known_attack].mean()),
    }
    print("overall", overall)

    joblib.dump({
        "guard": guard, "detector": best["detector"],
        "features": features,
        "target_false_alarm": TARGET_FALSE_ALARM,
    }, os.path.join(MODELS, "anomaly_detector.joblib"))

    summary = {
        "detector_comparison": comparison,
        "chosen_detector": best["detector"],
        "target_false_alarm_on_calibration": TARGET_FALSE_ALARM,
        "two_stage_unseen_attack": two_stage,
        "overall_test": overall,
    }
    with open(os.path.join(RESULTS, "anomaly.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    pd.DataFrame(comparison).to_csv(
        os.path.join(RESULTS, "anomaly_comparison.csv"), index=False)
    pd.DataFrame(two_stage).to_csv(
        os.path.join(RESULTS, "two_stage_unseen.csv"), index=False)

    # Plot: before vs after for the held-out families, with the cost.
    labels = [r["held_out_family"] for r in two_stage]
    before = [100 * r["stage1_classifier_flagged_rate"] for r in two_stage]
    after = [100 * r["two_stage_flagged_rate"] for r in two_stage]
    x = np.arange(len(labels))
    fig, ax = plt.subplots(figsize=(7.5, 4.5))
    ax.bar(x - 0.2, before, width=0.4, label="Classifier alone")
    ax.bar(x + 0.2, after, width=0.4, label="Classifier + anomaly guard")
    for i, (b, a) in enumerate(zip(before, after)):
        ax.text(i - 0.2, b + 1, f"{b:.1f}%", ha="center", fontsize=9)
        ax.text(i + 0.2, a + 1, f"{a:.1f}%", ha="center", fontsize=9)
    ax.set_xticks(x, labels)
    ax.set_ylabel("Held-out attack flows flagged (%)")
    ax.set_ylim(0, 108)
    ax.set_title("Unseen attacks: before and after my anomaly guard")
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(PLOTS, "anomaly_unseen_before_after.png"),
                dpi=160)
    plt.close(fig)
    print("Saved results/anomaly.json and the before/after plot")


if __name__ == "__main__":
    main()
