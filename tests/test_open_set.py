"""Tests for my open-set entropy score."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from open_set import (ENTROPY_THRESHOLD, entropy_suspicious,  # noqa: E402
                      probability_entropy)


def test_entropy_of_certain_and_uncertain():
    certain = probability_entropy([[1.0, 0.0, 0.0]])
    spread = probability_entropy([[0.4, 0.3, 0.3]])
    assert certain[0] < 1e-9
    assert spread[0] > 1.0
    assert not entropy_suspicious([[0.9999, 0.0001, 0.0]])
    assert entropy_suspicious([[0.4, 0.3, 0.3]])


def test_threshold_is_the_calibrated_one():
    # Median of my two held-out calibration thresholds; if this
    # changes, results/unseen_improvement.json must change with it.
    assert 0.004 < ENTROPY_THRESHOLD < 0.007
