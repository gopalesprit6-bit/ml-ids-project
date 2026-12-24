"""Automatic learning mode for my second guard on a new machine.

My anomaly guard shipped with the project learned "normal" from the
CICIDS2017 lab. On my own laptop that normal looks different, so the
guard called most of my ordinary traffic suspicious. Every machine has
its own normal, so on first Connect - when no local baseline exists -
my app now learns it by itself:

- Stage 1 (the classifier) guards normally from the first second.
- Flows stage 1 calls BENIGN are collected as examples of this
  machine's normal traffic. Flows stage 1 calls an attack are never
  collected, so a known attack cannot teach the guard that it is
  normal.
- Stage-2 "suspicious" alerts stay muted while learning; the app
  shows progress instead of crying wolf.
- After 2,000 benign flows (or 6 connected hours with at least 500
  flows, whichever comes first) the guard retrains on this machine's
  own normal traffic, saves itself to models/anomaly_local.joblib,
  and full protection switches on automatically.
- Later Connects load that local baseline automatically. A
  "Relearn normal traffic" button wipes it and starts again.

Honest limitation: learning trusts stage 1. An unseen attack that
stage 1 calls BENIGN during the learning window would be collected as
"normal" and could poison the baseline. Excluding stage-1 attacks
stops known attacks doing that; it cannot stop a genuinely new one.
That is why learning happens on my own machine during ordinary use,
and why the Relearn button exists if I ever suspect the baseline.
"""
import os
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LOCAL_GUARD_PATH = os.path.join(ROOT, "models", "anomaly_local.joblib")
LEARNING_STATE_PATH = os.path.join(ROOT, "models", "anomaly_learning.npz")

TARGET_FLOWS = 2000        # benign flows before full protection
MIN_FLOWS = 500            # never train on less than this
TIME_CAP_SECONDS = 6 * 3600  # or 6 connected hours, whichever first


def load_local_guard(path=LOCAL_GUARD_PATH):
    """My locally learned guard, or None if this machine has not learned yet."""
    if not os.path.exists(path):
        return None
    import joblib
    import __main__
    from anomaly import AnomalyGuard
    __main__.AnomalyGuard = AnomalyGuard
    return joblib.load(path)["guard"]


def reset_baseline(local_path=LOCAL_GUARD_PATH,
                   state_path=LEARNING_STATE_PATH):
    """Forget this machine's normal traffic; next Connect relearns."""
    for path in (local_path, state_path):
        if os.path.exists(path):
            os.remove(path)


class BaselineLearner:
    """Collects this machine's benign flows, then trains my guard."""

    def __init__(self, features, target=TARGET_FLOWS,
                 min_flows=MIN_FLOWS, time_cap=TIME_CAP_SECONDS,
                 local_path=LOCAL_GUARD_PATH,
                 state_path=LEARNING_STATE_PATH, trainer=None,
                 clock=time.monotonic):
        self.features = list(features)
        self.target = target
        self.min_flows = min_flows
        self.time_cap = time_cap
        self.local_path = local_path
        self.state_path = state_path
        self._trainer = trainer or self._train_guard
        self._clock = clock
        self.samples = []
        self.connected_seconds = 0.0
        self._session_start = None
        self.guard = load_local_guard(local_path)
        if self.guard is None:
            self._load_partial()

    # -- state ---------------------------------------------------------
    @property
    def learning(self):
        return self.guard is None

    @property
    def collected(self):
        return len(self.samples)

    def status_text(self):
        if not self.learning:
            return "Full protection - local normal traffic learned"
        return (f"Learning your normal traffic: "
                f"{self.collected}/{self.target} flows")

    def start_session(self):
        self._session_start = self._clock()

    def end_session(self):
        if self._session_start is not None:
            self.connected_seconds += self._clock() - self._session_start
            self._session_start = None
        if self.learning:
            self._save_partial()

    def _elapsed(self):
        extra = (self._clock() - self._session_start
                 if self._session_start is not None else 0.0)
        return self.connected_seconds + extra

    # -- learning --------------------------------------------------------
    def observe(self, row, stage1_label):
        """Offer one judged flow. Returns True when learning just finished.

        Only flows stage 1 calls BENIGN are collected - that is my
        poisoning guard for known attacks.
        """
        if not self.learning or stage1_label != "BENIGN":
            return False
        self.samples.append([float(v) for v in row])
        if self.collected % 100 == 0:
            self._save_partial()
        ready = (self.collected >= self.target or
                 (self.collected >= self.min_flows and
                  self._elapsed() >= self.time_cap))
        if ready:
            self._finish()
            return True
        return False

    def _finish(self):
        import numpy as np
        X = np.asarray(self.samples, dtype="float64")
        # 80% to fit, 20% held back to calibrate the threshold at my
        # usual ~1% false-alarm budget - same protocol as src/anomaly.py.
        cut = max(1, int(0.8 * len(X)))
        self.guard = self._trainer(X[:cut], X[cut:], self.features)
        import joblib
        os.makedirs(os.path.dirname(self.local_path), exist_ok=True)
        joblib.dump({"guard": self.guard, "detector": "One-Class SVM",
                     "features": self.features,
                     "learned_flows": int(len(X))}, self.local_path)
        self.samples = []
        if os.path.exists(self.state_path):
            os.remove(self.state_path)

    @staticmethod
    def _train_guard(X_fit, X_cal, features):
        from anomaly import fit_guard
        return fit_guard("One-Class SVM", X_fit, X_cal, features)

    def relearn(self):
        reset_baseline(self.local_path, self.state_path)
        self.guard = None
        self.samples = []
        self.connected_seconds = 0.0
        self._session_start = self._clock()

    # -- partial progress survives Disconnect ---------------------------
    def _save_partial(self):
        if not self.samples:
            return
        import numpy as np
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        np.savez_compressed(
            self.state_path,
            samples=np.asarray(self.samples, dtype="float64"),
            connected_seconds=np.array([self._elapsed()]))

    def _load_partial(self):
        if not os.path.exists(self.state_path):
            return
        try:
            import numpy as np
            data = np.load(self.state_path)
            samples = data["samples"]
            if samples.ndim == 2 and samples.shape[1] == len(self.features):
                self.samples = samples.tolist()
            self.connected_seconds = float(data["connected_seconds"][0])
        except Exception:
            # A damaged partial file should not block protection:
            # start learning again from zero.
            self.samples = []
            self.connected_seconds = 0.0
