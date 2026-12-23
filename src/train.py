"""Train and compare my four models on the same data, same split.

Logistic Regression is my simple baseline. Decision Tree is one tree.
Random Forest is many trees voting. XGBoost builds trees one after
another, each fixing the mistakes of the previous ones. I compare them
fairly: identical training rows, identical test rows, identical metrics.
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
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, precision_recall_fscore_support)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from data import clean, load_raw, sample_for_training

ROOT = os.path.join(os.path.dirname(__file__), "..")
RESULTS = os.path.join(ROOT, "results")
PLOTS = os.path.join(RESULTS, "plots")
MODELS = os.path.join(ROOT, "models")
SEED = 42


def make_models():
    return {
        "Logistic Regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=250, C=1.0),
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20, min_samples_leaf=5, random_state=SEED,
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=200, max_depth=24, min_samples_leaf=2,
            random_state=SEED, n_jobs=4,
        ),
        "XGBoost": XGBClassifier(
            n_estimators=300, max_depth=8, learning_rate=0.1,
            subsample=0.9, colsample_bytree=0.8, tree_method="hist",
            random_state=SEED, n_jobs=4,
        ),
    }


def evaluate(name, model, X_test, y_test, classes):
    start = time.perf_counter()
    pred = model.predict(X_test)
    seconds = time.perf_counter() - start
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, pred, average="macro", zero_division=0)
    w_precision, w_recall, w_f1, _ = precision_recall_fscore_support(
        y_test, pred, average="weighted", zero_division=0)
    # Binary view for the guard question: attack caught or missed?
    benign = list(classes).index("BENIGN")
    attack_true = y_test != benign
    attack_pred = pred != benign
    tp = int((attack_true & attack_pred).sum())
    fn = int((attack_true & ~attack_pred).sum())
    fp = int((~attack_true & attack_pred).sum())
    tn = int((~attack_true & ~attack_pred).sum())
    row = {
        "model": name,
        "accuracy": accuracy_score(y_test, pred),
        "macro_precision": precision,
        "macro_recall": recall,
        "macro_f1": f1,
        "weighted_f1": w_f1,
        "attack_recall": tp / (tp + fn) if tp + fn else 0.0,
        "false_alarm_rate": fp / (fp + tn) if fp + tn else 0.0,
        "predict_seconds_for_test": seconds,
        "flows_per_second": len(X_test) / seconds if seconds else 0.0,
    }
    report = classification_report(
        y_test, pred, target_names=classes, output_dict=True, zero_division=0)
    return row, pred, report


def plot_confusion(name, y_test, pred, classes):
    cm = confusion_matrix(y_test, pred, labels=range(len(classes)))
    fig, ax = plt.subplots(figsize=(8, 6.5))
    image = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(classes)), classes, rotation=40, ha="left")
    ax.set_yticks(range(len(classes)), classes)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(f"Confusion matrix - {name}")
    for i in range(len(classes)):
        for j in range(len(classes)):
            if cm[i, j]:
                ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center",
                        fontsize=7,
                        color="white" if cm[i, j] > cm.max() / 2 else "black")
    fig.colorbar(image, ax=ax, shrink=0.85)
    fig.tight_layout()
    path = os.path.join(PLOTS, f"confusion_{name.lower().replace(' ', '_')}.png")
    fig.savefig(path, dpi=160)
    plt.close(fig)
    return path


def main():
    os.makedirs(PLOTS, exist_ok=True)
    os.makedirs(MODELS, exist_ok=True)
    print("Loading CICIDS2017 flows...")
    X, y_family, y_label, report = clean(load_raw())
    print(f"clean rows: {report['rows_out']}, features: {len(report['features'])}")
    X, y = sample_for_training(X, y_family)
    print(f"sampled pool: {len(X)} rows")
    print(y.value_counts().to_dict())

    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(y)
    classes = list(encoder.classes_)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.25, random_state=SEED, stratify=y_encoded)
    print(f"train {len(X_train)}, test {len(X_test)}, classes {classes}")

    np.savez_compressed(
        os.path.join(RESULTS, "split.npz"),
        X_train=X_train.to_numpy(), X_test=X_test.to_numpy(),
        y_train=y_train, y_test=y_test,
        features=np.array(list(X.columns)), classes=np.array(classes))
    demo = X_test.copy()
    demo["Actual"] = encoder.inverse_transform(y_test)
    demo.sample(n=min(500, len(demo)), random_state=SEED).to_csv(
        os.path.join(RESULTS, "demo_flows.csv"), index=False)

    rows, reports, fitted = [], {}, {}
    for name, model in make_models().items():
        print(f"\nTraining {name}...")
        start = time.perf_counter()
        model.fit(X_train, y_train)
        train_seconds = time.perf_counter() - start
        row, pred, report_dict = evaluate(name, model, X_test, y_test, classes)
        row["train_seconds"] = train_seconds
        rows.append(row)
        reports[name] = report_dict
        fitted[name] = model
        plot_confusion(name, y_test, pred, classes)
        print({k: (round(v, 4) if isinstance(v, float) else v)
               for k, v in row.items()})

    table = pd.DataFrame(rows).sort_values("macro_f1", ascending=False)
    table.to_csv(os.path.join(RESULTS, "model_comparison.csv"), index=False)

    best_name = table.iloc[0]["model"]
    print(f"\nBest model by macro F1: {best_name}")
    joblib.dump(
        {"model": fitted[best_name], "model_name": best_name,
         "features": list(X.columns), "classes": classes},
        os.path.join(MODELS, "best_model.joblib"))
    for name, model in fitted.items():
        joblib.dump(model, os.path.join(
            MODELS, name.lower().replace(" ", "_") + ".joblib"))

    summary = {
        "cleaning": {k: v for k, v in report.items() if k != "features"},
        "feature_count": len(report["features"]),
        "sampled_pool_rows": int(len(X)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "classes": classes,
        "best_model": best_name,
        "models": rows,
        "per_class": reports,
    }
    with open(os.path.join(RESULTS, "results.json"), "w") as fh:
        json.dump(summary, fh, indent=2, default=str)
    print("Saved results/results.json and model_comparison.csv")


if __name__ == "__main__":
    main()
