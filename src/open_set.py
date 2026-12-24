"""My open-set score: how unsure my classifier is, as a signal.

My classifier must name one of its trained classes, so a new
attack often gets called BENIGN. But its class probabilities
spread out on traffic that fits no class cleanly. The entropy of
that probability spread turned out to be a better unseen-attack
signal than my anomaly guard alone: at a ~1% false-alarm budget
it flagged 10.9% of held-out Bot (guard alone: 2.1%) and 3.1%
of held-out PortScan (guard alone: 1.5%), measured with the
calibration benign flows excluded from training and thresholds
set on held-out benign traffic only. Full protocol and numbers:
src/unseen_improvement.py, results/unseen_improvement.json and
docs/UNSEEN_ATTACKS.md.

I run it alongside the anomaly guard, not instead of it: the
guard learns each machine's own normal traffic in live mode,
which this lab-calibrated entropy threshold cannot do.
"""
import numpy as np

# Median of the two held-out-family calibration thresholds
# (Bot model 0.00471, PortScan model 0.00644), each the 99th
# percentile of entropy on held-out benign flows.
ENTROPY_THRESHOLD = 0.00558


def probability_entropy(probs):
    """Entropy of class probabilities; higher means less certain."""
    probs = np.asarray(probs, dtype="float64")
    return -(probs * np.log(np.maximum(probs, 1e-12))).sum(axis=-1)


def entropy_suspicious(probs, threshold=ENTROPY_THRESHOLD):
    return probability_entropy(probs) > threshold
