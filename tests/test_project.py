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
