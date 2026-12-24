"""Tests for my automatic learning mode, with simulated flows.

No network and no real traffic: I feed the learner synthetic benign
rows and check it learns by itself, refuses attack flows, saves the
local baseline, and reloads it on the next Connect.
"""
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from learning_mode import BaselineLearner  # noqa: E402

FEATURES = [f"f{i}" for i in range(70)]


def benign_row(rng):
    return rng.normal(10.0, 1.0, size=len(FEATURES))


def make_learner(tmp_path, **kw):
    return BaselineLearner(
        FEATURES,
        local_path=str(tmp_path / "anomaly_local.joblib"),
        state_path=str(tmp_path / "anomaly_learning.npz"), **kw)


def test_learns_by_itself_and_switches_on(tmp_path):
    rng = np.random.default_rng(7)
    learner = make_learner(tmp_path, target=200, min_flows=100)
    assert learner.learning
    assert "0/200" in learner.status_text()
    finished = False
    for _ in range(200):
        finished = learner.observe(benign_row(rng), "BENIGN") or finished
    assert finished
    assert not learner.learning
    assert learner.guard is not None
    assert os.path.exists(tmp_path / "anomaly_local.joblib")
    # The learned guard flags a wild outlier, not ordinary traffic.
    assert learner.guard.flag(np.array([benign_row(rng)])) is not None
    wild = np.full((1, len(FEATURES)), 100000.0)
    assert learner.guard.flag(wild)[0]


def test_attack_flows_are_never_learned(tmp_path):
    rng = np.random.default_rng(3)
    learner = make_learner(tmp_path, target=50, min_flows=25)
    for _ in range(100):
        assert not learner.observe(benign_row(rng), "DoS")
    assert learner.collected == 0
    assert learner.learning


def test_baseline_reloads_and_relearn_resets(tmp_path):
    rng = np.random.default_rng(11)
    learner = make_learner(tmp_path, target=120, min_flows=60)
    for _ in range(120):
        learner.observe(benign_row(rng), "BENIGN")
    assert not learner.learning
    # Next Connect: baseline loads by itself, no learning needed.
    again = make_learner(tmp_path, target=120, min_flows=60)
    assert not again.learning
    assert "Full protection" in again.status_text()
    # Relearn forgets it and starts again.
    again.relearn()
    assert again.learning
    assert again.collected == 0
    assert not os.path.exists(tmp_path / "anomaly_local.joblib")


def test_partial_progress_survives_disconnect(tmp_path):
    rng = np.random.default_rng(5)
    learner = make_learner(tmp_path, target=2000, min_flows=500)
    learner.start_session()
    for _ in range(150):
        learner.observe(benign_row(rng), "BENIGN")
    learner.end_session()
    again = make_learner(tmp_path, target=2000, min_flows=500)
    assert again.learning
    assert again.collected == 150


def test_time_cap_finishes_with_min_flows(tmp_path):
    rng = np.random.default_rng(9)
    now = [0.0]
    learner = make_learner(tmp_path, target=2000, min_flows=100,
                           time_cap=3600, clock=lambda: now[0])
    learner.start_session()
    for _ in range(100):
        assert not learner.observe(benign_row(rng), "BENIGN")
    now[0] = 3601.0
    assert learner.observe(benign_row(rng), "BENIGN")
    assert not learner.learning
