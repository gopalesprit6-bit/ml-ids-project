"""Tests for my live capture path, using synthetic packets I build
byte by byte - no network needed: python -m pytest tests/test_live.py -q"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_features import FEATURES, FlowTable, parse_ipv4  # noqa: E402


def tcp_packet(src, dst, sport, dport, flags, window=64240, payload=b""):
    tcp_len = 20 + len(payload)
    total = 20 + tcp_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0,
                     bytes(int(x) for x in src.split(".")),
                     bytes(int(x) for x in dst.split(".")))
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4,
                      flags, window, 0, 0)
    return ip + tcp + payload


def test_parse_and_flow_features():
    table = FlowTable(idle_timeout=5)
    t = 1000.0
    packets = [
        tcp_packet("192.168.1.5", "93.184.216.34", 51000, 443, 0x02),
        tcp_packet("93.184.216.34", "192.168.1.5", 443, 51000, 0x12),
        tcp_packet("192.168.1.5", "93.184.216.34", 51000, 443, 0x18,
                   payload=b"x" * 200),
        tcp_packet("93.184.216.34", "192.168.1.5", 443, 51000, 0x18,
                   payload=b"y" * 1200),
        tcp_packet("192.168.1.5", "93.184.216.34", 51000, 443, 0x11),
        tcp_packet("93.184.216.34", "192.168.1.5", 443, 51000, 0x11),
    ]
    for i, raw in enumerate(packets):
        pkt = parse_ipv4(raw, ts=t + i * 0.01)
        assert pkt is not None
        table.add(pkt)
    done = table.finished(now=t + 1)
    assert len(done) == 1
    flow = done[0]
    summary = flow.summary()
    assert summary["protocol"] == "TCP"
    assert summary["packets"] == 6
    feats = flow.features()
    assert len(feats) == len(FEATURES) == 70
    by_name = dict(zip(FEATURES, feats))
    assert by_name["Destination Port"] == 443
    assert by_name["Total Fwd Packets"] == 3
    assert by_name["Total Backward Packets"] == 3
    assert by_name["SYN Flag Count"] == 2
    assert by_name["FIN Flag Count"] == 2
    assert by_name["Init_Win_bytes_forward"] == 64240
    assert by_name["act_data_pkt_fwd"] == 1


def test_live_predictor_judges_a_flow():
    from live_capture import LivePredictor
    table = FlowTable()
    raw = tcp_packet("192.168.1.5", "93.184.216.34", 51000, 443, 0x18,
                     payload=b"x" * 500)
    table.add(parse_ipv4(raw, ts=1000.0))
    flow = table.drain_all()[0]
    verdict = LivePredictor().predict(flow.features())
    assert verdict["prediction"]
    assert isinstance(verdict["alert"], bool)
    assert verdict["stage"] in (0, 1, 2)
