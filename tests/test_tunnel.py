"""Bewertung „antwortet der Tunnel?“."""
from custom_components.unifi_controller.tunnel import TunnelState, evaluate


def flow(t, rx, ip="10.9.0.1", port=443, tx=2):
    return {"flow_start_time": t * 1000, "flow_end_time": (t + 1) * 1000,
            "destination": {"ip": ip, "port": port},
            "traffic_data": {"packets_tx": tx, "packets_rx": rx}}


def test_no_traffic_keeps_state():
    assert evaluate([], TunnelState(), 100).ok is None
    assert evaluate([], TunnelState(ok=True, last_reply=5), 100).ok is True
    assert evaluate([], TunnelState(ok=False, last_reply=5), 100).ok is False


def test_replies():
    st = evaluate([flow(10, 3), flow(11, 0)], TunnelState(), 100)
    assert st.ok is True and st.last_reply == 11


def test_radius_outage_single_server():
    assert evaluate([flow(20 + i, 0, port=1812) for i in range(4)],
                    TunnelState(ok=True, last_reply=10), 100).ok is False


def test_two_targets_silent():
    fl = [flow(20 + i, 0, ip=f"10.9.0.{i % 2}") for i in range(4)]
    assert evaluate(fl, TunnelState(ok=True, last_reply=10), 100).ok is False


def test_single_dead_host_is_no_outage():
    fl = [flow(20 + i, 0, port=161) for i in range(30)]
    assert evaluate(fl, TunnelState(ok=True, last_reply=10), 100).ok is True


def test_recovers_with_first_reply():
    fl = [flow(20 + i, 0, ip=f"10.9.0.{i % 2}") for i in range(6)] + [flow(40, 1)]
    assert evaluate(fl, TunnelState(ok=False, last_reply=10), 100).ok is True


def test_running_flows_without_counters_ignored():
    fl = [{"time": 20_000, "destination": {"ip": f"10.9.0.{i}"}} for i in range(9)]
    assert evaluate(fl, TunnelState(ok=True, last_reply=10), 100).ok is True
