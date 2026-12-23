"""Small tests I can run any time: python -m pytest tests/ -q"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from data import family_of  # noqa: E402


def test_family_grouping():
    assert family_of("BENIGN") == "BENIGN"
    assert family_of("DoS Hulk") == "DoS"
    assert family_of("FTP-Patator") == "Brute Force"
    assert family_of("Web Attack � XSS") == "Web Attack"
    assert family_of("Heartbleed") == "Other Attack"


def test_model_bundle_exists_and_predicts():
    import pandas as pd
    from predict import classify, load_bundle

    bundle = load_bundle()
    assert bundle["features"]
    assert "BENIGN" in bundle["classes"]
    demo = pd.read_csv(os.path.join(
        os.path.dirname(__file__), "..", "results", "demo_flows.csv"))
    result = classify(demo.head(20))
    assert len(result) == 20
    assert set(result["predicted"]).issubset(set(bundle["classes"]))


def test_results_files_exist():
    root = os.path.join(os.path.dirname(__file__), "..", "results")
    for name in ("model_comparison.csv", "results.json",
                 "lightweight.csv", "experiments.json"):
        assert os.path.exists(os.path.join(root, name)), name


def test_anomaly_guard_exists_and_flags():
    import pandas as pd
    from predict import classify, load_guard

    guard = load_guard()
    assert guard is not None
    demo = pd.read_csv(os.path.join(
        os.path.dirname(__file__), "..", "results", "demo_flows.csv"))
    result = classify(demo.head(50))
    assert "suspicious" in result.columns
    assert "stage" in result.columns
    # Every suspicious flow must also be an alert with a reason.
    suspicious = result[result["suspicious"]]
    assert suspicious["alert"].all()
    assert (suspicious["reasons"] != "").all()


def test_anomaly_results_exist():
    root = os.path.join(os.path.dirname(__file__), "..", "results")
    for name in ("anomaly.json", "anomaly_comparison.csv",
                 "two_stage_unseen.csv"):
        assert os.path.exists(os.path.join(root, name)), name
