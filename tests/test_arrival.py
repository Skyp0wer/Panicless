"""A delayed local datagram reader must not manufacture a change in request rate."""

import pytest

from panicless.stream.model import ONION_SCOPE, SCOPE, SIZE, State
from panicless.stream.monitor import Monitor, Snapshot

MS = 1_000_000
HEAD = b"<190>Dec 26 13:02:09 myshop: v2|"


def frame(number, action="catalog"):
    return HEAD + f"{action}|200|1|0.019|{number}".encode("ascii")


def feed(m, number, *, spacing=10, queued=False, missing=None, inverted=False):
    for i in range(SIZE):
        stamp = number * 1000 + i * spacing
        read = number * 1000 + (SIZE - 1) * spacing if queued else stamp
        if inverted and i == 11:
            stamp -= 2 * spacing
        arrived = None if i == missing else stamp * MS
        m.receive(frame((number - 1) * SIZE + i + 1), read / 1000, arrived_ns=arrived)
    return m.state.last


@pytest.mark.parametrize(
    "scope", [SCOPE, ONION_SCOPE, "edge.web." + "a" * 64, "edge.onion." + "b" * 64]
)
def test_read_backlog_does_not_change_training_or_silence_true_changes(scope):
    m = Monitor(State(scope=scope), 0)
    for i in range(1, 10):
        row = feed(m, i, queued=i in {2, 7, 8})
        assert row.learned and row.values.values["pace"] == pytest.approx(100)
    assert m.state.active.groups == 9 and m.state.alerts == m.state.excluded == 0
    assert feed(m, 10, spacing=1, queued=True).phase == "watch"
    assert feed(m, 11, spacing=1, queued=True).phase == "alert"
    assert feed(m, 12, queued=True).phase == "recovering"
    assert feed(m, 13, queued=True).phase == "recovered"
    assert m.state.alerts == 1 and not m.state.open_alert
    s = m.snapshot(13.2)
    assert s.paused_total == s.state.invalid == s.state.gaps == 0 and s.total == 13 * SIZE
    assert s.state.last_alert.changes[0].metric == "pace"
    assert s.state.last_alert.values.values["pace"] == 950
    assert Snapshot.model_validate_json(s.model_dump_json()) == s
    assert "arrived" not in s.model_dump_json()


@pytest.mark.parametrize("missing", [0, 1, 7, 18, 19])
def test_missing_arrival_falls_back_to_read_clock_for_whole_group(missing):
    m = Monitor(State(scope=SCOPE), 0)
    assert feed(m, 1, queued=True, missing=missing).values.values["pace"] == 950
    assert feed(m, 2, queued=True).values.values["pace"] == pytest.approx(100)


@pytest.mark.parametrize(
    "scope", [SCOPE, ONION_SCOPE, "edge.web." + "a" * 64, "edge.onion." + "b" * 64]
)
def test_progress_tracks_acceptance_recovery_and_a_real_interruption(scope):
    from panicless.stream.report import dashboard

    m = Monitor(State(scope=scope), 0)
    for i in range(1, 6):
        feed(m, i, spacing=1 if i == 1 else 10)
    s = m.snapshot(5.2)
    assert s.state.excluded == s.warmup_remaining == 1 and not s.timing_only
    assert "Осталось принять групп — 1" in dashboard(s)
    assert feed(m, 6).phase == "ready" and not m.snapshot(6.2).warmup_remaining
    assert feed(m, 7, spacing=1).phase == "watch"
    assert feed(m, 8, spacing=1).phase == "alert"
    s = m.snapshot(8.2)
    assert s.recovery_remaining == 2 and s.timing_only and s.state.alerts == 1
    assert s.timing_signal == "pace" and "Вырос темп запросов." in dashboard(s)
    assert feed(m, 9).phase == "recovering" and m.snapshot(9.2).recovery_remaining == 1
    assert feed(m, 10, spacing=1).phase == "alert"
    assert m.snapshot(10.2).recovery_remaining == 2 and m.state.alerts == 1
    assert feed(m, 11).phase == "recovering"
    restart = Monitor.for_datagrams(m.state.model_copy(deep=True), 11.3)
    assert restart.snapshot(11.4).recovery_remaining == 2
    assert feed(restart, 12).phase == "recovering"
    assert feed(restart, 13).phase == "recovered"
    assert not restart.snapshot(13.2).recovery_remaining
    assert restart.state.initial == restart.state.active and restart.state.gaps == 1


def test_backwards_arrival_disqualifies_only_one_group():
    m = Monitor(State(scope=SCOPE), 0)
    assert feed(m, 1, queued=True, inverted=True).values.values["pace"] == 950
    assert feed(m, 2, queued=True).values.values["pace"] == pytest.approx(100)


def test_arrival_does_not_hide_loss_reset_or_stale_delivery():
    m = Monitor(State(scope=SCOPE), 0)
    m.receive(frame(1), 5, arrived_ns=MS)
    # Message 2 was lost. No pairing across the break, even if the socket drains at once.
    for i in range(20):
        m.receive(frame(i + 3), 5, arrived_ns=(1000 + i * 10) * MS)
    current = m.snapshot(5)
    assert current.state.gaps == current.state.discarded == 1
    assert current.state.last.values.values["pace"] == pytest.approx(100)
    assert current.state.last.at == current.last_signal == current.last_request == 5
    assert current.total == 21 and current.sequenced and current.minute == 21
    m.receive(frame(23, "pall"), 6, arrived_ns=1300 * MS)
    assert m.snapshot(41).guard is True
    late = m.snapshot(42)
    assert late.delivery == "stale" and late.guard is None and late.state.gaps == 2


def test_arrival_only_affects_pace_not_service_latency_or_recent_counts():
    m = Monitor(State(scope=SCOPE), 0)
    known = Monitor(State(scope=SCOPE), 0)
    for i in range(20):
        f = frame(i + 1, "session" if i % 2 else "catalog")
        m.receive(f, 40, arrived_ns=(i + 1) * 10 * MS)
        known.receive(f, 40)
    measured = m.state.last.values.values
    original = known.state.last.values.values
    assert measured == {**original, "pace": pytest.approx(100)}
    assert original["pace"] == 950 and measured["latency"] == 19
    assert m.snapshot(40).recent == known.snapshot(40).recent


@pytest.mark.parametrize("missing", [False, True])
def test_service_signal_cannot_bridge_a_clock_change(missing):
    m = Monitor(State(scope=SCOPE), 0)
    for i in range(1, 22):
        action = "pall" if i == 10 else "catalog"
        stamp = None if i == 10 and missing else i * 10 * MS
        m.receive(frame(i, action), 5, arrived_ns=stamp)
    s = m.snapshot(5)
    assert s.total == SIZE and s.guard and s.orders_guard
    assert m.state.last.values.values["pace"] == pytest.approx(950 if missing else 95)
