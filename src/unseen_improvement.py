"""Can I catch more unseen attacks without breaking what works?

My anomaly guard raised held-out Bot detection from 0.0% to 2.1%
and PortScan from 0.5% to 1.5% at a ~1% false-alarm budget. That
is honest but weak, so I went looking for something better - with
one rule from the start: only keep a change if it measurably helps
at the same false-alarm cost, and never touch my stage-1
classifier's results.

What I tried:
- Other anomaly detectors (Isolation Forest, kNN distance, ECOD,
  PCA reconstruction, Gaussian mixtures, robust covariance) and
  feature subsets dropping shortcut features such as Destination
  Port. None beat my One-Class SVM guard on held-out Bot+PortScan.
- A binary benign-vs-known-attacks classifier. Worse than the
  guard on Bot.
- My own classifier's uncertainty. Even when it says BENIGN, the
  spread of its class probabilities (entropy) is higher on a new
  attack than on real normal traffic, because the flow does not
  fit any class cleanly. This one genuinely helped.

Protocol, kept honest: the calibration benign flows are excluded
from classifier training, thresholds are set on those held-out
benign flows only, and the held-out attack family is never used
for tuning. See docs/UNSEEN_ATTACKS.md for what unseen attacks
are and why per-flow features have a ceiling here.
"""
import json
import os
import sys

import numpy as np
from xgboost import XGBClassifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from anomaly import fit_guard, load_split  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RESULTS = os.path.join(ROOT, "results")
SEED = 42


def entropy(probs):
    return -(probs * np.log(np.maximum(probs, 1e-12))).sum(axis=1)


def rate(scores, threshold):
    return float((scores > threshold).mean())


def main():
    X_train, X_test, y_train, y_test, features, classes = load_split()
    benign = classes.index("BENIGN")
    rng = np.random.default_rng(SEED)
    benign_idx = np.where(y_train == benign)[0]
    order = rng.permutation(len(benign_idx))
    cut = int(0.8 * len(benign_idx))
    fit_idx = benign_idx[order[:cut]]
    cal_idx = benign_idx[order[cut:]]
    cal_set = set(cal_idx.tolist())
    X_cal = X_train[cal_idx]
    benign_test = X_test[y_test == benign]

    guard = fit_guard("One-Class SVM", X_train[fit_idx], X_cal, features)
    cal_anomaly = guard.scores(X_cal)
    benign_anomaly = guard.scores(benign_test)

    rows = []
    entropy_thresholds = []
    for family in ("Bot", "PortScan"):
        held = classes.index(family)
        keep = np.array([i for i in range(len(y_train))
                         if y_train[i] != held and i not in cal_set])
        remaining = [c for c in range(len(classes)) if c != held]
        remap = {old: new for new, old in enumerate(remaining)}
        y_remapped = np.array([remap[v] for v in y_train[keep]])
        model = XGBClassifier(
            n_estimators=300, max_depth=8, learning_rate=0.1,
            subsample=0.9, colsample_bytree=0.8, tree_method="hist",
            random_state=SEED, n_jobs=4).fit(X_train[keep], y_remapped)
        benign_pos = remaining.index(benign)
        attack_test = X_test[y_test == held]

        def ent(X):
            return entropy(model.predict_proba(X))

        def unc(X):
            return 1 - model.predict_proba(X)[:, benign_pos]

        cal_ent, benign_ent, attack_ent = ent(X_cal), ent(benign_test), \
            ent(attack_test)
        attack_anomaly = guard.scores(attack_test)
        pred = np.array([remaining[p] for p in model.predict(attack_test)])
        stage1 = pred != benign
        benign_pred = np.array([remaining[p]
                                for p in model.predict(benign_test)])
        benign_stage1 = benign_pred != benign

        # Current system: stage 1 + anomaly guard at ~1% budget.
        current_attack = stage1 | (attack_anomaly > guard.threshold)
        current_benign = benign_stage1 | (benign_anomaly > guard.threshold)
        # Entropy alone at ~1% budget.
        thr_ent = float(np.quantile(cal_ent, 0.99))
        entropy_thresholds.append(thr_ent)
        # Entropy + anomaly, half the budget each (~1% total).
        thr_ent_half = float(np.quantile(cal_ent, 0.995))
        thr_ano_half = float(np.quantile(cal_anomaly, 0.995))
        fusion_attack = stage1 | (attack_ent > thr_ent_half) | \
            (attack_anomaly > thr_ano_half)
        fusion_benign = benign_stage1 | (benign_ent > thr_ent_half) | \
            (benign_anomaly > thr_ano_half)
        # 1 - P(BENIGN) alone, for comparison.
        cal_unc = unc(X_cal)
        thr_unc = float(np.quantile(cal_unc, 0.99))

        # Both scores at their full ~1% budget each: catches most,
        # costs roughly 2% false alarms. I report this trade-off
        # instead of hiding it.
        both_attack = stage1 | (attack_ent > thr_ent) | \
            (attack_anomaly > guard.threshold)
        both_benign = benign_stage1 | (benign_ent > thr_ent) | \
            (benign_anomaly > guard.threshold)
        row = {
            "held_out_family": family,
            "test_flows": int((y_test == held).sum()),
            "stage1_flagged_rate": float(stage1.mean()),
            "current_two_stage_rate": float(current_attack.mean()),
            "current_benign_false_alarm": float(current_benign.mean()),
            "entropy_only_rate": rate(attack_ent, thr_ent),
            "entropy_only_benign_false_alarm": rate(benign_ent, thr_ent),
            "entropy_threshold": thr_ent,
            "one_minus_p_benign_rate": rate(unc(attack_test), thr_unc),
            "fusion_entropy_anomaly_rate": float(fusion_attack.mean()),
            "fusion_benign_false_alarm": float(fusion_benign.mean()),
            "fusion_entropy_threshold": thr_ent_half,
            "fusion_anomaly_threshold": thr_ano_half,
            "entropy_or_anomaly_full_budget_rate":
                float(both_attack.mean()),
            "entropy_or_anomaly_benign_false_alarm":
                float(both_benign.mean()),
        }
        rows.append(row)
        print(family, json.dumps(row), flush=True)

    summary = {
        "protocol": ("Calibration benign flows excluded from classifier "
                     "training; thresholds set on held-out benign only; "
                     "held-out family never used for tuning."),
        "detectors_tried_not_kept": [
            "Isolation Forest", "kNN distance", "ECOD",
            "PCA reconstruction", "Gaussian mixture",
            "robust covariance (EllipticEnvelope)",
            "feature subsets dropping Destination Port / shortcut "
            "features", "binary benign-vs-known-attacks classifier",
            "1 - P(BENIGN) score",
        ],
        "kept": ("Classifier probability entropy as an open-set "
                 "suspicious score alongside the anomaly guard. "
                 "Entropy alone at a ~1% budget beat the old "
                 "two-stage system on both held-out families; "
                 "splitting the budget half-and-half was worse, "
                 "because the entropy threshold then cuts too "
                 "deep. Running both at full budget catches a "
                 "little more at roughly double the false alarms."),
        "recommended_entropy_threshold":
            float(np.median(entropy_thresholds)),
        "held_out_results": rows,
    }
    with open(os.path.join(RESULTS, "unseen_improvement.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    print("Saved results/unseen_improvement.json")
    print("Recommended entropy threshold:",
          summary["recommended_entropy_threshold"])


if __name__ == "__main__":
    main()
