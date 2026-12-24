"""My live capture engine: Connect, watch my own traffic, Disconnect.

I capture only my own machine's network interface. On Windows I use a
raw socket with SIO_RCVALL, which needs the app to run as
administrator but needs no extra driver install. On Linux I use an
AF_PACKET socket (root or CAP_NET_RAW). If scapy is installed I can
use it instead, but I do not depend on it.

Every finished flow goes through my two guards: the XGBoost
classifier names known attacks, the anomaly guard flags flows that do
not look like my normal traffic. Only metadata is ever read - packet
headers, sizes and timings. Encrypted content stays encrypted and
invisible, which is exactly how a real IDS sees it too.
"""
import os
import socket
import sqlite3
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flow_features import FEATURES, FlowTable, parse_packet  # noqa: E402
from learning_mode import BaselineLearner, reset_baseline  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class LivePredictor:
    """My two guards, loaded once, predicting flow by flow."""

    def __init__(self):
        import joblib
        bundle = joblib.load(os.path.join(ROOT, "models", "best_model.joblib"))
        self.model = bundle["model"]
        self.features = bundle["features"]
        self.classes = bundle["classes"]
        # Stage 2 learns this machine's own normal traffic. With no
        # local baseline yet it starts in learning mode automatically:
        # stage-1 alerts work from the first second, stage-2
        # "suspicious" stays muted until learning finishes, then full
        # protection switches on by itself. The shipped lab-trained
        # guard is only a fallback if learning cannot run.
        self.learner = BaselineLearner(self.features)
        self.learner.start_session()
        self.guard = self.learner.guard
        if self.guard is None:
            guard_path = os.path.join(
                ROOT, "models", "anomaly_detector.joblib")
            if os.path.exists(guard_path):
                import __main__
                from anomaly import AnomalyGuard
                __main__.AnomalyGuard = AnomalyGuard
                self.lab_guard = joblib.load(guard_path)["guard"]
            else:
                self.lab_guard = None
        else:
            self.lab_guard = None
        self._explainer = None

    @property
    def learning(self):
        return self.learner.learning

    def learning_status(self):
        return self.learner.status_text()

    def relearn(self):
        """Forget this machine's normal traffic and learn it again."""
        self.learner.relearn()
        self.guard = None

    def close(self):
        self.learner.end_session()

    def predict(self, feature_values):
        """feature_values: list aligned with flow_features.FEATURES."""
        import numpy as np
        row = dict(zip(FEATURES, feature_values))
        X = np.array([[row.get(name, 0.0) for name in self.features]],
                     dtype="float32")
        pred = int(self.model.predict(X)[0])
        label = self.classes[pred]
        stage1 = label != "BENIGN"
        # Open-set score: probability entropy. It works from the
        # first second, even while stage 2 is still learning this
        # machine's normal traffic.
        from open_set import ENTROPY_THRESHOLD, probability_entropy
        entropy = float(probability_entropy(
            self.model.predict_proba(X))[0])
        entropy_flag = (not stage1) and entropy > ENTROPY_THRESHOLD
        score = 0.0
        suspicious = False
        reasons = ""
        just_learned = False
        if self.learning:
            # Stage 2 is still learning this machine's normal traffic.
            # Stage-1 attack alerts fire normally; stage-2 suspicious
            # stays muted, and benign flows become learning examples.
            # Attack flows are never collected (poisoning guard).
            # Flows my uncertainty score flags are not collected as
            # normal either - a possible unseen attack must not
            # teach the guard that it is normal.
            just_learned = self.learner.observe(
                X[0], "SUSPICIOUS" if entropy_flag else label)
            if just_learned:
                self.guard = self.learner.guard
            if stage1:
                reasons = self._shap_reasons(X, pred)
            elif entropy_flag:
                suspicious = True
                reasons = (f"classifier uncertainty (entropy) = "
                           f"{entropy:.4f} above my "
                           f"{ENTROPY_THRESHOLD} threshold - this flow "
                           f"fits no known class cleanly, possible "
                           f"unseen attack")
            elif just_learned:
                reasons = ("Learning finished - my second guard now "
                           "knows this machine's normal traffic. "
                           "Full protection is on.")
            else:
                reasons = (f"Stage 2 is learning: "
                           f"{self.learner.collected}/"
                           f"{self.learner.target} normal flows. "
                           f"Anomaly alerts start when it finishes; "
                           f"uncertainty alerts already work.")
        else:
            if self.guard is not None:
                score = float(self.guard.scores(X)[0])
                suspicious = (not stage1) and score > self.guard.threshold
            suspicious = suspicious or entropy_flag
            if stage1:
                reasons = self._shap_reasons(X, pred)
            elif suspicious:
                parts = []
                if entropy_flag:
                    parts.append(
                        f"classifier uncertainty (entropy) = "
                        f"{entropy:.4f} above my {ENTROPY_THRESHOLD} "
                        f"threshold - this flow fits no known class "
                        f"cleanly, possible unseen attack")
                if self.guard is not None and score > self.guard.threshold:
                    parts.append(self.guard.reasons(X[0]))
                reasons = "; ".join(parts)
        return {
            "prediction": label if stage1 else (
                "SUSPICIOUS" if suspicious else "BENIGN"),
            "alert": bool(stage1 or suspicious),
            "stage": 1 if stage1 else (2 if suspicious else 0),
            "anomaly_score": round(score, 4),
            "entropy_score": round(entropy, 4),
            "reasons": reasons,
            "learning": self.learning,
            "learning_progress": (self.learner.collected,
                                  self.learner.target),
            "just_learned": just_learned,
        }

    def _shap_reasons(self, X, pred):
        try:
            import numpy as np
            import shap
            if self._explainer is None:
                self._explainer = shap.TreeExplainer(self.model)
            values = self._explainer.shap_values(X)
            if isinstance(values, list):
                contrib = np.asarray(values[pred])[0]
            else:
                arr = np.asarray(values)
                contrib = arr[0, :, pred] if arr.ndim == 3 else arr[0]
            best = np.argsort(np.abs(contrib))[::-1][:3]
            return "; ".join(
                f"{self.features[i]} = {X[0, i]:.4g} (push {contrib[i]:+.3f})"
                for i in best)
        except Exception:
            return ""


class FlowLogger:
    """I save every judged flow to SQLite and a daily CSV while connected."""

    def __init__(self, log_dir=None):
        self.log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(self.log_dir, exist_ok=True)
        self.db_path = os.path.join(self.log_dir, "live_flows.db")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS flows ("
            "ts REAL, time TEXT, src TEXT, dst TEXT, protocol TEXT,"
            " packets INTEGER, bytes INTEGER, duration_s REAL,"
            " prediction TEXT, alert INTEGER, stage INTEGER,"
            " anomaly_score REAL, reasons TEXT)")
        self._db.commit()

    def log(self, summary, verdict):
        day = time.strftime("%Y-%m-%d")
        csv_path = os.path.join(self.log_dir, f"live_flows_{day}.csv")
        with self._lock:
            self._db.execute(
                "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (time.time(), summary["time"], summary["src"],
                 summary["dst"], summary["protocol"], summary["packets"],
                 summary["bytes"], summary["duration_s"],
                 verdict["prediction"], int(verdict["alert"]),
                 verdict["stage"], verdict["anomaly_score"],
                 verdict["reasons"]))
            self._db.commit()
            new_file = not os.path.exists(csv_path)
            with open(csv_path, "a", encoding="utf-8") as fh:
                if new_file:
                    fh.write("time,src,dst,protocol,packets,bytes,"
                             "duration_s,prediction,alert,stage,"
                             "anomaly_score,reasons\n")
                reasons = verdict["reasons"].replace(",", ";")
                fh.write(
                    f"{summary['time']},{summary['src']},{summary['dst']},"
                    f"{summary['protocol']},{summary['packets']},"
                    f"{summary['bytes']},{summary['duration_s']},"
                    f"{verdict['prediction']},{int(verdict['alert'])},"
                    f"{verdict['stage']},{verdict['anomaly_score']},"
                    f"{reasons}\n")


def own_ip_addresses():
    """My machine's own IPv4 addresses, to pick the capture interface."""
    # The address my default route uses comes first: that is my real
    # network interface, not a VPN/virtual adapter like Tailscale.
    ordered = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        ordered.append(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None,
                                       socket.AF_INET):
            ip = info[4][0]
            if ip not in ordered and not ip.startswith("127."):
                ordered.append(ip)
    except OSError:
        pass
    return [ip for ip in ordered if not ip.startswith("127.")]


def own_ipv6_addresses():
    """My machine's own IPv6 addresses, global ones first.

    Many networks (and my campus may be one) run IPv6 alongside
    IPv4. An IDS that only watches IPv4 would miss every IPv6
    flow, so I look for my IPv6 addresses too. Link-local
    (fe80::) addresses come last because they need a scope id
    to bind and carry only local traffic.
    """
    ordered = []
    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        probe.connect(("2001:4860:4860::8888", 80))
        ordered.append(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None,
                                       socket.AF_INET6):
            ip = info[4][0].split("%")[0]
            if ip not in ordered and ip != "::1":
                ordered.append(ip)
    except OSError:
        pass
    ordered = [ip for ip in ordered if ip != "::1"]
    ordered.sort(key=lambda ip: ip.lower().startswith("fe80"))
    return ordered


class CaptureEngine:
    """Connect = start capturing my own interface. Disconnect = stop.

    on_flow(summary, verdict) is called for every judged flow.
    on_packet(packet) is called for raw packet counters if given.
    """

    def __init__(self, on_flow, on_packet=None, interface_ip=None):
        self.on_flow = on_flow
        self.on_packet = on_packet
        self.interface_ip = interface_ip
        self.table = FlowTable()
        self.predictor = None
        self.logger = None
        self._stop = threading.Event()
        self._threads = []
        self.stats = {"packets": 0, "flows": 0, "alerts": 0,
                      "suspicious": 0, "bytes": 0,
                      "ipv4_packets": 0, "ipv6_packets": 0}
        self.error = None
        self.ipv6_error = None
        self._sockets = []

    # -- socket setup -------------------------------------------------
    def _open_sockets(self):
        """One socket per address family I can get on my own machine.

        IPv4 must work. IPv6 is best-effort: if this machine or
        network has no IPv6, I keep guarding IPv4 and record why
        IPv6 is off instead of failing the whole Connect.
        """
        if not sys.platform.startswith("win"):
            # Linux: one AF_PACKET socket sees both families.
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.ntohs(0x0003))
            return [sock]
        ip = self.interface_ip or (own_ip_addresses() or [None])[0]
        if not ip:
            raise RuntimeError(
                "I could not find my own network interface address.")
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                             socket.IPPROTO_IP)
        sock.bind((ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        # SIO_RCVALL: give me every packet on my own interface.
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        sockets = [sock]
        # IPv6: a second raw socket bound to my own IPv6 address.
        # Windows raw IPv6 capture is more limited than IPv4
        # SIO_RCVALL - it can miss some traffic a driver like
        # Npcap would see - but it needs no extra install, and
        # what it does see is judged by the same two guards.
        for ip6 in own_ipv6_addresses():
            try:
                sock6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                                      socket.IPPROTO_IPV6)
                sock6.bind((ip6, 0))
                try:
                    # Ask Windows to include the IPv6 header, so my
                    # parser sees the same bytes as on Linux.
                    sock6.setsockopt(socket.IPPROTO_IPV6,
                                     socket.IPV6_HDRINCL, 1)
                except (OSError, AttributeError):
                    pass
                try:
                    sock6.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                except (OSError, AttributeError):
                    pass
                sockets.append(sock6)
                break
            except OSError as exc:
                self.ipv6_error = str(exc)
        else:
            if not own_ipv6_addresses():
                self.ipv6_error = "no IPv6 address on this machine"
        return sockets

    # -- main loops ---------------------------------------------------
    def start(self):
        self.predictor = LivePredictor()
        self.logger = FlowLogger()
        self._sockets = self._open_sockets()
        self._stop.clear()
        for sock in self._sockets:
            sock.settimeout(0.5)
            thread = threading.Thread(
                target=self._capture_loop, args=(sock,), daemon=True)
            thread.start()
            self._threads.append(thread)
        thread = threading.Thread(target=self._judge_loop, daemon=True)
        thread.start()
        self._threads.append(thread)

    def stop(self):
        self._stop.set()
        for sock in self._sockets:
            try:
                if sys.platform.startswith("win"):
                    sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        self._sockets = []
        for flow in self.table.drain_all():
            self._judge(flow)
        if self.predictor is not None:
            # Save partial learning progress so Disconnect does not
            # throw away what stage 2 has already learned.
            self.predictor.close()
        self._threads = []

    def relearn(self):
        if self.predictor is not None:
            self.predictor.relearn()

    def learning_status(self):
        if self.predictor is None:
            return ""
        return self.predictor.learning_status()

    def _capture_loop(self, sock):
        while not self._stop.is_set():
            try:
                raw = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._stop.is_set():
                    self.error = str(exc)
                break
            if not sys.platform.startswith("win"):
                if len(raw) < 14:
                    continue
                eth_type = (raw[12] << 8) | raw[13]
                if eth_type not in (0x0800, 0x86DD):  # IPv4 or IPv6
                    continue
                raw = raw[14:]
            pkt = parse_packet(raw)
            if pkt is None:
                continue
            self.stats["packets"] += 1
            self.stats["bytes"] += pkt.length
            if pkt.ip_version == 6:
                self.stats["ipv6_packets"] += 1
            else:
                self.stats["ipv4_packets"] += 1
            self.table.add(pkt)
            if self.on_packet:
                self.on_packet(pkt)

    def _judge_loop(self):
        while not self._stop.is_set():
            time.sleep(1.0)
            for flow in self.table.finished():
                self._judge(flow)

    def _judge(self, flow):
        if len(flow.packets) < 1:
            return
        summary = flow.summary()
        verdict = self.predictor.predict(flow.features())
        self.stats["flows"] += 1
        if verdict["alert"]:
            self.stats["alerts"] += 1
        if verdict["stage"] == 2:
            self.stats["suspicious"] += 1
        if self.logger:
            self.logger.log(summary, verdict)
        self.on_flow(summary, verdict)


def is_admin():
    if sys.platform.startswith("win"):
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def relaunch_as_admin():
    """Ask Windows for administrator rights (the UAC Yes tap)."""
    import ctypes
    params = " ".join(f'"{arg}"' for arg in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, params, None, 1)
