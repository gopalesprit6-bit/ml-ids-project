"""I turn live packets into flows and CICIDS2017-style features.

My model was trained on CICFlowMeter features, so for live capture I
recompute the same 70 features from packet headers myself. Most of
them are exact arithmetic on the packets I saw (lengths, timings, flag
counts, header lengths, initial window sizes). A few are honest
approximations, and I document them in docs/LIVE_CAPTURE.md:

- Active/Idle times: CICFlowMeter uses its own activity threshold; I
  use a 1-second gap to split active periods, so these are close, not
  identical.
- Subflow counts: I report the whole flow as one subflow.
- Fwd Header Length.1 is a duplicated column in the training CSV, so
  I fill it with the same value as Fwd Header Length.

Only packet metadata is used - headers, sizes and timings. I never
look inside encrypted payloads, and I only capture my own machine.
"""
import math
import struct
import time

FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets",
    "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max",
    "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max",
    "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
    "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Fwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s",
    "Bwd Packets/s", "Min Packet Length", "Max Packet Length",
    "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count", "Down/Up Ratio",
    "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1", "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


class Packet:
    """One parsed IP packet: metadata only, never payload content."""

    __slots__ = ("ts", "src", "dst", "sport", "dport", "proto", "length",
                 "header_len", "flags", "window", "payload_len")

    def __init__(self, ts, src, dst, sport, dport, proto, length,
                 header_len, flags=0, window=0, payload_len=0):
        self.ts = ts
        self.src = src
        self.dst = dst
        self.sport = sport
        self.dport = dport
        self.proto = proto
        self.length = length
        self.header_len = header_len
        self.flags = flags          # TCP flag bits, 0 for UDP/ICMP
        self.window = window        # TCP window size
        self.payload_len = payload_len


def parse_ipv4(raw, ts=None):
    """Parse one raw IPv4 packet (starting at the IP header)."""
    if len(raw) < 20 or (raw[0] >> 4) != 4:
        return None
    ihl = (raw[0] & 0x0F) * 4
    total_len = struct.unpack("!H", raw[2:4])[0] or len(raw)
    proto = raw[9]
    src = ".".join(str(b) for b in raw[12:16])
    dst = ".".join(str(b) for b in raw[16:20])
    body = raw[ihl:total_len]
    sport = dport = 0
    flags = window = 0
    header_len = 0
    payload_len = max(0, total_len - ihl)
    if proto == 6 and len(body) >= 20:            # TCP
        sport, dport = struct.unpack("!HH", body[0:4])
        data_off = (body[12] >> 4) * 4
        flags = body[13] | ((body[12] & 0x01) << 8)   # + NS bit as CWE-ish
        window = struct.unpack("!H", body[14:16])[0]
        header_len = data_off
        payload_len = max(0, total_len - ihl - header_len)
    elif proto == 17 and len(body) >= 8:          # UDP
        sport, dport = struct.unpack("!HH", body[0:4])
        header_len = 8
        payload_len = max(0, total_len - ihl - header_len)
    elif proto == 1:                              # ICMP
        header_len = 8
        payload_len = max(0, total_len - ihl - header_len)
    return Packet(ts if ts is not None else time.time(), src, dst,
                  sport, dport, proto, total_len, header_len,
                  flags, window, payload_len)


def _stats(values):
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / len(values)
    return mean, math.sqrt(var), max(values), min(values)


def _iats(times):
    return [(b - a) * 1e6 for a, b in zip(times, times[1:])]  # microseconds


class Flow:
    """Packets of one connection, both directions.

    The first packet I see defines the forward direction, exactly like
    CICFlowMeter. A flow is finished when I see FIN/RST from both
    sides, or when it has been idle too long.
    """

    def __init__(self, first):
        self.key = self.make_key(first)
        self.src, self.sport = first.src, first.sport
        self.dst, self.dport = first.dst, first.dport
        self.proto = first.proto
        self.packets = []        # (packet, is_forward)
        self.start = first.ts
        self.last = first.ts
        self.fin_seen = set()
        self.add(first)

    @staticmethod
    def make_key(pkt):
        a = (pkt.src, pkt.sport)
        b = (pkt.dst, pkt.dport)
        return (pkt.proto, a, b) if a <= b else (pkt.proto, b, a)

    def add(self, pkt):
        forward = (pkt.src == self.src and pkt.sport == self.sport)
        self.packets.append((pkt, forward))
        self.last = pkt.ts
        if pkt.flags & 0x01 or pkt.flags & 0x04:   # FIN or RST
            self.fin_seen.add(forward)

    @property
    def closed(self):
        return len(self.fin_seen) >= 2 or (
            self.packets and self.packets[-1][0].flags & 0x04)

    def summary(self):
        total_bytes = sum(p.length for p, _ in self.packets)
        return {
            "time": time.strftime("%H:%M:%S", time.localtime(self.start)),
            "src": f"{self.src}:{self.sport}",
            "dst": f"{self.dst}:{self.dport}",
            "protocol": PROTO_NAMES.get(self.proto, str(self.proto)),
            "packets": len(self.packets),
            "bytes": total_bytes,
            "duration_s": round(self.last - self.start, 3),
        }

    def features(self):
        fwd = [p for p, f in self.packets if f]
        bwd = [p for p, f in self.packets if not f]
        all_pkts = [p for p, _ in self.packets]
        duration_us = max((self.last - self.start) * 1e6, 1.0)
        duration_s = duration_us / 1e6

        fwd_len = [p.length for p in fwd]
        bwd_len = [p.length for p in bwd]
        all_len = [p.length for p in all_pkts]
        f_mean, f_std, f_max, f_min = _stats(fwd_len)
        b_mean, b_std, b_max, b_min = _stats(bwd_len)
        a_mean, a_std, a_max, a_min = _stats(all_len)

        flow_iat = _iats([p.ts for p in all_pkts])
        fwd_iat = _iats([p.ts for p in fwd])
        bwd_iat = _iats([p.ts for p in bwd])
        fi_mean, fi_std, fi_max, fi_min = _stats(flow_iat)
        fw_mean, fw_std, fw_max, fw_min = _stats(fwd_iat)
        bw_mean, bw_std, bw_max, bw_min = _stats(bwd_iat)

        def flag_count(bit, pkts=all_pkts):
            return sum(1 for p in pkts if p.flags & bit)

        fwd_header = sum(p.header_len for p in fwd)
        bwd_header = sum(p.header_len for p in bwd)
        total_fwd_len = sum(fwd_len)
        total_bwd_len = sum(bwd_len)

        init_win_fwd = next((p.window for p in fwd if p.proto == 6), -1)
        init_win_bwd = next((p.window for p in bwd if p.proto == 6), -1)
        act_data_fwd = sum(1 for p in fwd if p.payload_len > 0)
        seg_sizes = [p.header_len for p in fwd if p.proto == 6]
        min_seg_fwd = min(seg_sizes) if seg_sizes else 0

        # Active/Idle: split the flow wherever the gap exceeds 1 second.
        active, idle = [], []
        run_start = all_pkts[0].ts
        prev = all_pkts[0].ts
        for p in all_pkts[1:]:
            gap = p.ts - prev
            if gap > 1.0:
                active.append((prev - run_start) * 1e6)
                idle.append(gap * 1e6)
                run_start = p.ts
            prev = p.ts
        active.append((prev - run_start) * 1e6)
        if len(active) == 1:
            # CICFlowMeter reports Active/Idle as 0 for a flow with no
            # idle break - most training flows are exactly that. I
            # match it, otherwise every live flow looks abnormal.
            active = [0.0]
        act_mean, act_std, act_max, act_min = _stats(active)
        idl_mean, idl_std, idl_max, idl_min = _stats(idle)

        values = {
            "Destination Port": self.dport,
            "Flow Duration": duration_us,
            "Total Fwd Packets": len(fwd),
            "Total Backward Packets": len(bwd),
            "Total Length of Fwd Packets": total_fwd_len,
            "Total Length of Bwd Packets": total_bwd_len,
            "Fwd Packet Length Max": f_max, "Fwd Packet Length Min": f_min,
            "Fwd Packet Length Mean": f_mean, "Fwd Packet Length Std": f_std,
            "Bwd Packet Length Max": b_max, "Bwd Packet Length Min": b_min,
            "Bwd Packet Length Mean": b_mean, "Bwd Packet Length Std": b_std,
            "Flow Bytes/s": sum(all_len) / duration_s,
            "Flow Packets/s": len(all_pkts) / duration_s,
            "Flow IAT Mean": fi_mean, "Flow IAT Std": fi_std,
            "Flow IAT Max": fi_max, "Flow IAT Min": fi_min,
            "Fwd IAT Total": sum(fwd_iat), "Fwd IAT Mean": fw_mean,
            "Fwd IAT Std": fw_std, "Fwd IAT Max": fw_max,
            "Fwd IAT Min": fw_min,
            "Bwd IAT Total": sum(bwd_iat), "Bwd IAT Mean": bw_mean,
            "Bwd IAT Std": bw_std, "Bwd IAT Max": bw_max,
            "Bwd IAT Min": bw_min,
            "Fwd PSH Flags": flag_count(0x08, fwd),
            "Fwd URG Flags": flag_count(0x20, fwd),
            "Fwd Header Length": fwd_header,
            "Bwd Header Length": bwd_header,
            "Fwd Packets/s": len(fwd) / duration_s,
            "Bwd Packets/s": len(bwd) / duration_s,
            "Min Packet Length": a_min, "Max Packet Length": a_max,
            "Packet Length Mean": a_mean, "Packet Length Std": a_std,
            "Packet Length Variance": a_std ** 2,
            "FIN Flag Count": flag_count(0x01),
            "SYN Flag Count": flag_count(0x02),
            "RST Flag Count": flag_count(0x04),
            "PSH Flag Count": flag_count(0x08),
            "ACK Flag Count": flag_count(0x10),
            "URG Flag Count": flag_count(0x20),
            "CWE Flag Count": flag_count(0x100),
            "ECE Flag Count": flag_count(0x40),
            "Down/Up Ratio": (len(bwd) // len(fwd)) if fwd else 0,
            "Average Packet Size": a_mean,
            "Avg Fwd Segment Size": f_mean,
            "Avg Bwd Segment Size": b_mean,
            "Fwd Header Length.1": fwd_header,
            "Subflow Fwd Packets": len(fwd),
            "Subflow Fwd Bytes": total_fwd_len,
            "Subflow Bwd Packets": len(bwd),
            "Subflow Bwd Bytes": total_bwd_len,
            "Init_Win_bytes_forward": init_win_fwd,
            "Init_Win_bytes_backward": init_win_bwd,
            "act_data_pkt_fwd": act_data_fwd,
            "min_seg_size_forward": min_seg_fwd,
            "Active Mean": act_mean, "Active Std": act_std,
            "Active Max": act_max, "Active Min": act_min,
            "Idle Mean": idl_mean, "Idle Std": idl_std,
            "Idle Max": idl_max, "Idle Min": idl_min,
        }
        return [float(values[name]) for name in FEATURES]


class FlowTable:
    """Collects packets into flows and hands out finished ones."""

    def __init__(self, idle_timeout=15.0, active_timeout=60.0):
        self.flows = {}
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.packets_seen = 0

    def add(self, pkt):
        self.packets_seen += 1
        key = Flow.make_key(pkt)
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(pkt)
            self.flows[key] = flow
        else:
            flow.add(pkt)
        return flow

    def finished(self, now=None):
        """Flows that are closed, idle too long, or running too long."""
        now = now if now is not None else time.time()
        done = []
        for key, flow in list(self.flows.items()):
            if (flow.closed
                    or now - flow.last > self.idle_timeout
                    or now - flow.start > self.active_timeout):
                done.append(flow)
                del self.flows[key]
        return done

    def drain_all(self):
        done = list(self.flows.values())
        self.flows.clear()
        return done
