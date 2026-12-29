"""An adjustment to a virtual machine's wall clock must not certify old traffic."""

from types import SimpleNamespace

import pytest

from panicless.stack import health
from panicless.stack.settings import Installation, Origin
from panicless.stream import clock, partial, wire
from panicless.stream.model import State
from panicless.stream.monitor import Monitor, Snapshot

NS = 10**9


class Time:
    tick = 2_500 * NS
    wall = 1_780_000_000 * NS

    def monotonic_ns(self):
        return self.tick

    def time_ns(self):
        return self.wall

    def time(self):
        return self.wall / NS

    def advance(self, delta):
        self.wall += delta
        self.tick += delta


def event(index, action="catalog"):
    body = "429|0" if action == "cartwait" else "200|1"
    return (
        f"<190>Dec 26 13:02:09 panicless: v2|{action}|{body}|0.019|{index};p.0.0.0.u.0"
    ).encode()


@pytest.fixture
def lab(monkeypatch):
    config = Installation(
        instance="1" * 32,
        project="resume",
        listeners={"web": {}, "onion": {}},
        application=Origin(example="myshop", upstream="http://app:8000"),
    )
    timer = Time()
    for module in (health, clock, wire):
        monkeypatch.setattr(module, "time", timer)

    def start(side):
        m = Monitor.for_datagrams(State(scope=config.scope(side)), timer.time())
        return m, clock.ObserverClock(m)

    return SimpleNamespace(timer=timer, config=config, start=start)


@pytest.mark.parametrize("side", ["web", "onion"])
@pytest.mark.parametrize("seconds", [36, -36, 6100, -6100])
def test_new_pulse_must_be_visible_without_restarting_after_a_clock_step(lab, side, seconds):
    m, now = lab.start(side)
    m.receive(event(1, "pall"), now())
    m.receive(event(2, "cartwait"), now())
    assert health.live(m.snapshot(now()), lab.config, side)
    lab.timer.wall += seconds * NS
    s = m.snapshot(now())
    assert s.at == int(lab.timer.time()) and s.started <= s.at
    assert s.delivery == "waiting" and not health.live(s, lab.config, side)
    assert s.guard is s.orders_guard is s.last_request is s.last_signal is None
    assert s.state.discarded == s.paused_total == s.total == s.state.gaps == 1
    assert s.minute == s.partial == 0 and s.interrupted
    assert Snapshot.model_validate_json(s.model_dump_json()) == s
    assert not partial.seal(m)
    m.receive(event(3), now())
    assert not health.live(m.snapshot(now()), lab.config, side)
    for n in range(4, 103):
        lab.timer.advance(2 * NS)
        m.receive(event(n, "pall"), now())
        s = m.snapshot(now())
        assert health.live(s, lab.config, side)
        assert s.state.gaps == 1 and s.state.invalid == 0 and s.total == 2
        assert s.at == s.last_signal == int(lab.timer.time())
    assert m.pulses == 100
    assert s.state.survey.recovering == 19 and sum(s.state.survey.hours) == 2
    assert State.model_validate_json(m.checkpoint()).discarded == 2


@pytest.mark.parametrize("side", ["web", "onion"])
@pytest.mark.parametrize("step", [-8_000_000, 9_000_000, 0])
def test_subsecond_adjustments_cannot_split_a_group(lab, side, step):
    m, now = lab.start(side)
    for n in range(1, 21):
        if n == 14:
            lab.timer.wall += step
        lab.timer.advance(10**6)
        m.receive(event(n), now())
    s = m.snapshot(now())
    assert s.state.groups == 1 and s.total == 20 and s.minute == 20
    assert s.state.gaps == s.state.invalid == s.state.discarded == 0


def test_realign_before_datagram_keeps_duplicate_detection_and_requires_new_guard(lab):
    m, now = lab.start("onion")
    for n in range(1, 20):
        m.receive(event(n), now())
    lab.timer.wall += 6000 * NS
    m.receive(event(20), now())
    s = m.snapshot(now())
    assert s.total == 20 and s.partial == 1 and s.state.groups == 0 and s.state.discarded == 19
    assert s.minute == 1 and s.state.gaps == 1 and not health.live(s, lab.config, "onion")
    lab.timer.wall -= 6000 * NS
    m.receive(event(20), now())
    s = m.snapshot(now())
    assert s.state.invalid == 1 and s.total == s.state.discarded == 20 and not s.partial
    assert not health.live(s, lab.config, "onion")


def test_scheduled_out_reader_gets_a_second_clock_sample(lab, monkeypatch):
    m, now = lab.start("web")
    m.receive(event(1), now())
    original = lab.timer.time_ns

    def pause():
        lab.timer.advance(3 * NS)
        monkeypatch.setattr(lab.timer, "time_ns", original)
        return original()

    monkeypatch.setattr(lab.timer, "time_ns", pause)
    s = m.snapshot(now())
    assert s.at == int(lab.timer.time())
    assert s.state.gaps == 0 and s.partial == 1 and s.delivery == "live"


def test_full_idle_interval_still_makes_the_observer_stale(lab):
    m, now = lab.start("web")
    m.receive(event(1, "pall"), now())
    m.receive(event(2), now())
    lab.timer.advance((wire.STALE + 1) * NS)
    s = m.snapshot(now())
    assert s.delivery == "stale" and s.state.gaps == 1 and s.state.discarded == 1
    lab.timer.wall -= 3600 * NS
    s = m.snapshot(now())
    assert s.state.gaps == 1 and not health.live(s, lab.config, "web")
    m.receive(event(3, "pall"), now())
    assert health.live(m.snapshot(now()), lab.config, "web")


@pytest.mark.parametrize("side", ["web", "onion"])
@pytest.mark.parametrize("seconds", [-6100, 36, 6100, -36])
@pytest.mark.parametrize("after_read", [False, True])
def test_clock_step_while_an_unfinished_group_is_in_transit(
    lab, monkeypatch, side, seconds, after_read
):
    from panicless.stream import monitor

    for module in (partial, monitor):
        monkeypatch.setattr(module, "time", lab.timer)
    m, now = lab.start(side)
    m.receive(event(1, "cartwait"), now(), arrived_ns=lab.timer.tick)
    blob = partial.seal(m)
    assert blob and b"clock_offset" not in m.checkpoint()
    saved = State.model_validate_json(m.checkpoint())
    identity = partial.checkpoint(saved)
    fresh = Monitor.for_datagrams(saved, now())
    if not after_read:
        lab.timer.wall += seconds * NS
    fresh.tail = partial.read(blob, identity)
    if after_read:
        assert fresh.tail
        lab.timer.wall += seconds * NS
    else:
        assert fresh.tail is None
    lab.timer.advance(1_000_000)
    fresh.receive(event(2), lab.timer.time(), arrived_ns=lab.timer.tick)
    snap = fresh.snapshot(lab.timer.time())
    assert snap.total == 2 and snap.paused_total == 1
    assert snap.partial == snap.state.discarded == snap.state.gaps == 1
    assert not snap.state.invalid and not snap.state.groups


@pytest.mark.parametrize("side", ["web", "onion"])
def test_microcorrection_does_not_cancel_a_valid_transfer(lab, monkeypatch, side):
    from panicless.stream import monitor

    for module in (partial, monitor):
        monkeypatch.setattr(module, "time", lab.timer)
    m, now = lab.start(side)
    m.receive(event(1), now(), arrived_ns=lab.timer.tick)
    blob = partial.seal(m)
    saved = State.model_validate_json(m.checkpoint())
    key = partial.checkpoint(saved)
    fresh = Monitor.for_datagrams(saved, now())
    lab.timer.wall -= 8_000_000
    fresh.tail = partial.read(blob, key)
    assert fresh.tail
    lab.timer.advance(1_000_000)
    fresh.receive(event(2), now(), arrived_ns=lab.timer.tick)
    snap = fresh.snapshot(now())
    assert snap.total == snap.partial == 2 and not snap.state.discarded
    assert snap.state.gaps == 1 and not snap.state.invalid


def test_unreliable_clock_comparison_cannot_change_the_reference(lab, monkeypatch):
    m, now = lab.start("onion")
    m.receive(event(1), now())
    original = lab.timer.time_ns

    def pause():
        value = original()
        lab.timer.advance(4_000_000)
        return value

    lab.timer.wall += 60 * NS
    monkeypatch.setattr(lab.timer, "time_ns", pause)
    s = m.snapshot(now())
    assert s.state.gaps == 0 and s.partial == 1 and abs(s.at - lab.timer.time()) > wire.STALE
    monkeypatch.setattr(lab.timer, "time_ns", original)
    s = m.snapshot(now())
    assert s.at == int(lab.timer.time()) and s.state.gaps == 1 and s.state.discarded == 1


@pytest.mark.parametrize("when", ["seal", "read", "apply"])
def test_uncertain_clock_does_not_transfer_a_group(lab, monkeypatch, when):
    from panicless.stream import monitor

    for module in (partial, monitor):
        monkeypatch.setattr(module, "time", lab.timer)
    m, now = lab.start("web")
    m.receive(event(1, "cartwait"), now(), arrived_ns=lab.timer.tick)
    if when == "seal":
        monkeypatch.setattr(partial, "clock_offset", lambda: None)
    blob = partial.seal(m)
    assert bool(blob) == (when != "seal")
    saved = State.model_validate_json(m.checkpoint())
    checksum = partial.checkpoint(saved)
    fresh = Monitor.for_datagrams(saved, now())
    if when == "read":
        monkeypatch.setattr(partial, "clock_offset", lambda: None)
    fresh.tail = partial.read(blob, checksum)
    assert bool(fresh.tail) == (when == "apply")
    if when == "apply":
        monkeypatch.setattr(partial, "clock_offset", lambda: None)
    fresh.receive(event(2), now(), arrived_ns=lab.timer.tick)
    s = fresh.snapshot(now())
    assert s.total == 2 and s.partial == s.paused_total == s.state.discarded == 1
    assert s.state.invalid == 0 and s.state.gaps == 1


@pytest.mark.parametrize("side", ["web", "onion"])
@pytest.mark.parametrize("change", [-1, 1])
def test_exact_step_preserves_training_and_breaks_an_open_recovery(lab, side, change):
    m, now = lab.start(side)

    def group(n, ms):
        for i in range(20):
            lab.timer.advance(ms * 10**6)
            m.receive(event(n * 20 + i + 1), now(), arrived_ns=lab.timer.tick)
        return m.state.last.phase

    for i in range(5):
        group(i, 10)
    assert group(5, 1) == "watch" and group(6, 1) == "alert"
    assert group(7, 10) == "recovering" and m.snapshot(now()).recovery_remaining == 1
    before = m.state.active.model_copy(deep=True)
    lab.timer.wall += change * NS
    s = m.snapshot(now())
    assert s.state.open_alert and s.recovery_remaining == 2 and s.interrupted
    assert s.state.active == before and not s.minute and s.total == 160
    assert group(8, 10) == "recovering" and group(9, 10) == "recovered"
    assert m.state.gaps == m.state.alerts == 1 and not m.state.open_alert
    assert m.state.active == before and m.state.groups == 10
    assert State.model_validate_json(m.checkpoint()) == m.state
