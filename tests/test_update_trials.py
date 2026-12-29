"""Evidence of single-attempt purchases. No Docker or external traffic."""

import io
import json
from email.message import Message
from types import SimpleNamespace

import pytest

from examples import continuity_check as direct
from examples import onion_update as tor
from examples.myshop.live.onion import update as route


@pytest.mark.parametrize("release_after", [0, 5, 6, 14, None])
def test_long_checkout_keeps_progress_but_never_finishes_before_release(release_after):
    tail = json.dumps(direct.ORDER).encode()[-15:]
    chunks = []

    def release(period):
        assert period == 2 and b"".join(chunks) == tail[: len(chunks)]
        return len(chunks) == release_after

    client = SimpleNamespace(send=chunks.append)
    signal = SimpleNamespace(wait=release)
    if release_after is None:
        with pytest.raises(ValueError, match="held too long"):
            direct.finish_order(client, tail, signal)
        assert b"".join(chunks) == tail[:-1]
    else:
        direct.finish_order(client, tail, signal)
        assert len(chunks) == release_after + 1 and b"".join(chunks) == tail


@pytest.mark.parametrize("failure", [None, "closed", "changed", "role", "marker", "stale"])
def test_idle_visit_requires_one_connection_and_the_same_gateway(monkeypatch, failure):
    transport = object()
    attempts = []
    opened = []
    sent = []
    clock = [21.0]

    class Transport:
        sock = None
        auto_open = True

        def connect(self):
            assert not opened
            opened.append(True)
            self.sock = transport

        def close(self):
            self.sock = None

    client = Transport()

    def send(path, status, *, cookie, connection):
        assert status == 200 and cookie == "demo"
        assert connection is client and not connection.auto_open
        assert connection.sock is transport
        attempts.append(path)
        message = Message()
        if path == "/api/me" or failure != "marker":
            message["X-Panicless-Trial"] = "previous"
        if path == "/api/me":
            if failure == "closed":
                connection.close()
            value = {"role": "manager" if failure == "role" else "viewer"}
        else:
            assert sent == [2.15]
            if failure == "changed":
                connection.sock = object()
            if failure == "stale":
                raise ConnectionResetError
            value = [{"id": 1}]
        return message, json.dumps(value).encode()

    def pause(seconds):
        clock[0] += seconds
        sent.append(seconds)

    ready = SimpleNamespace(set=lambda: None)
    monkeypatch.setattr(direct, "HTTPConnection", lambda *_a, **_kw: client)
    monkeypatch.setattr(direct, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=pause))
    flow = SimpleNamespace(buyer="demo", send=send, port=9099)
    if failure:
        with pytest.raises((ValueError, ConnectionResetError)):
            direct.Flow.revisit(flow, ready)
    else:
        started, resumed = direct.Flow.revisit(flow, ready)
        assert resumed - started == pytest.approx(2.15)
    assert opened == [True] and client.sock is None
    assert attempts == ["/api/me"] + ([] if failure in ("closed", "role") else ["/api/products"])


@pytest.mark.parametrize("kind", ["buy", "read"])
@pytest.mark.parametrize(
    "fault", [None, "early", "late", "held", "in_progress", "ordinary", "lost"]
)
def test_short_path_requires_a_new_confirmed_read_and_purchase_during_switch(kind, fault):
    def item(action):
        changed = action == kind
        end = (
            2.2
            if changed and fault == "in_progress"
            else 1
            if changed and fault == "early"
            else 9
            if changed and fault == "late"
            else 5
        )
        return direct.Visit(
            end,
            0.5,
            action == "buy",
            changed and fault == "held",
            not (changed and fault == "ordinary"),
        )

    entries = [item(k) for k in ("buy", "read") if k != kind or fault != "lost"]
    if fault:
        with pytest.raises(ValueError, match="short"):
            direct.short_path(entries, 2, 8)
    else:
        assert direct.short_path(entries, 2, 8) == {"reads": 1, "purchases": 1}


@pytest.mark.parametrize(
    "fault", [None, "current", "second", "duplicate", "unrelated", "held", "keep-alive"]
)
def test_only_first_requests_with_a_single_close_signal_from_initial_gateway_count(fault):
    msg = Message()
    if fault != "current":
        msg["X-Panicless-Trial"] = "previous"
    msg["Connection"] = "keep-alive" if fault == "keep-alive" else "close"
    if fault == "duplicate":
        msg["Connection"] = "close"
    assert direct.short_response(
        msg,
        "/api/orders",
        422 if fault == "unrelated" else 201,
        fresh=fault != "second",
        held=fault == "held",
    ) is (fault is None)
    if not fault:
        assert direct.short_response(msg, "/api/products", 200, fresh=True, held=False)
        assert direct.short_response(msg, "/api/me", 200, fresh=True, held=False)
        assert not direct.short_response(msg, "/api/orders", 200, fresh=True, held=False)


def test_checkout_and_purchase_counts_stop_before_container_verification():
    items = [
        direct.Visit(2, 0.500, True, False),
        direct.Visit(3, 0.015, True, False),
        direct.Visit(4, 0.800, False, False),
        direct.Visit(5, 10.400, True, True),
        direct.Visit(6, 0.004, True, False),
        direct.Visit(7, 0.900, True, False),
    ]
    # The next checkout finishes exactly at the boundary, another during Docker checks.
    s = direct.window(items, 3, 6)
    assert s["purchases"] == 2 and s["deliberately_slow"] == 1
    assert s["checkout"]["samples"] == 1 and s["checkout"]["maximum_ms"] == 15
    assert s["latency"]["samples"] == 2 and s["latency"]["maximum_ms"] == 800
    assert direct.window(items, 6, 7)["checkout"]["maximum_ms"] == 4


def test_latency_slices_are_per_phase_and_exclude_only_deliberately_held_orders():
    samples = SimpleNamespace(
        times=[
            direct.Visit(2, 8, False, False),
            direct.Visit(3, 0.002, False, False),
            direct.Visit(4, 0.030, True, False),
            direct.Visit(5, 10.4, True, True),
        ]
    )
    assert direct.Flow.latency(samples, 1) == {
        "samples": 2,
        "p50_ms": 2,
        "p95_ms": 30,
        "p99_ms": 30,
        "maximum_ms": 30,
    }
    with pytest.raises(ValueError, match="latency"):
        direct.Flow.latency(samples, 3)


def test_segments_of_slowest_order_come_from_the_same_purchase():
    times = [(0.01, 0.1, 0.09), (0.34, 0.02, 0.005), (0.05, 0.03, 0.01)]
    stats = route.purchases_latency(times)
    assert stats["samples"] == 3 and stats["maximum_ms"] == 360
    assert stats["inside"]["maximum_ms"] == 90
    assert stats["slowest"] == dict(connect_ms=340, http_ms=20, inside_ms=5)
    assert tor.measured(stats, 3)


@pytest.mark.parametrize("final", [False, True])
@pytest.mark.parametrize(
    "fault",
    [
        None,
        "extra",
        "orders",
        "empty",
        "ledger",
        "timing",
        "samples",
        "bool",
        "reversed",
        "identifier",
        "duplicate_gateway",
        "gateway_count",
        "gateway_name",
        "gateway_leak",
        "gateway_bool",
        "segments",
        "inside",
        "mismatch",
        "slowest",
    ],
)
def test_private_client_summary_matches_exact_traffic(monkeypatch, final, fault):
    def metrics(n):
        return route.purchases_latency([(0.005, 0.003, 0.001)] * n)

    checkout = metrics(11)
    data = dict(
        requests=35 + final,
        purchases=11,
        gateways=route.gateway_runs([True] * 3 + [False] * 6 + [True] * 2),
        p99_ms=7,
        maximum_ms=9,
        checkout=checkout,
        window=metrics(6),
    )
    if fault == "duplicate_gateway":
        data["gateways"][1]["gateway"] = "previous"
    if fault == "gateway_count":
        data["gateways"][1]["purchases"] += 1
    if fault == "gateway_name":
        data["gateways"][0]["gateway"] = "unverified"
    if fault == "gateway_leak":
        data["gateways"][0]["id"] = "not-for-output"
    if fault == "gateway_bool":
        data["gateways"][2]["purchases"] = True
        data["gateways"][1]["purchases"] += 1
    if fault == "samples":
        data["window"]["samples"] = 12
    if fault == "bool":
        data["checkout"]["p50_ms"] = True
    if fault == "reversed":
        data["window"]["p95_ms"] = 9
    if fault == "segments":
        data["window"]["connect"]["samples"] = 5
    if fault == "inside":
        data["window"]["inside"]["maximum_ms"] = 4
    if fault == "mismatch":
        data["checkout"]["slowest"]["connect_ms"] = 4
    if fault == "slowest":
        data["checkout"]["slowest"]["inside_ms"] = 2.2
    if fault == "identifier":
        data["window"]["id"] = "not-for-output"
    if final:
        data["ledger_ok"] = True
    if fault == "extra":
        data["address"] = "not-for-output"
    if fault == "orders":
        data["purchases"] = 12
    if fault == "ledger":
        data["ledger_ok"] = False
    if fault == "timing":
        data["maximum_ms"] = 3
    stream = io.BytesIO(b"" if fault == "empty" else json.dumps(data).encode() + b"\n")
    client = SimpleNamespace(stdout=stream, stdin=io.BytesIO())
    monkeypatch.setattr(tor.select, "select", lambda *args: ([stream], [], []))
    command = b"finish" if final else b"sample"
    if fault:
        with pytest.raises(ValueError):
            tor.sample(client, command)
    else:
        assert tor.sample(client, command) == data
    assert client.stdin.getvalue() == command + b"\n"


@pytest.mark.parametrize(
    "markers,expected",
    [([], False), (["previous"], True), (["wrong"], None), (["previous"] * 2, None)],
)
def test_only_the_disposable_gateway_has_one_marker(markers, expected):
    headers = Message()
    for value in markers:
        headers["X-Panicless-Trial"] = value
    if expected is None:
        with pytest.raises(ValueError):
            route.previous(headers)
    else:
        assert route.previous(headers) is expected


def test_ledger_order_determines_gateway_runs_even_if_two_buyers_finish_out_of_order():
    flow = SimpleNamespace(handled=[(2, True), (4, False), (3, True), (5, True)])
    evidence = direct.Flow.gateways(flow)
    assert evidence == [
        dict(gateway="previous", purchases=2),
        dict(gateway="current", purchases=1),
        dict(gateway="previous", purchases=1),
    ]
    assert direct.matches(evidence, 4, 3)
    assert not direct.matches(evidence, 3, 3)
    assert not direct.matches(evidence, 4, 1)
    assert not direct.matches(evidence[1:], 2, 2)
