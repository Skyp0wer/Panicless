"""Only the next ordered, same-profile event can continue a cleanly transferred group."""

import json
import time

import pytest

from panicless.stream import monitor, partial, wire
from panicless.stream.model import State
from panicless.stream.monitor import IDLE, Monitor, Snapshot

MS = 1_000_000
WEB = "edge.web." + "a" * 64
ONION = "edge.onion." + "b" * 64


def frame(seq, *, action="catalog", mode="p", limits=1, pause=False):
    body = "429|0" if pause else "200|1"
    sample = "1.0.b.0" if pause else "0.0.u.0"
    return (
        f"<190>Dec 26 13:02:09 panicless: v2|{action}|{body}|0.019|{seq};{mode}.{limits}.{sample}"
    ).encode()


def old(scope=ONION, n=5):
    m = Monitor.for_datagrams(State(scope=scope), 100)
    start = time.monotonic_ns() - 2_000 * MS
    for i in range(1, n + 1):
        m.receive(frame(i), 100 + i / 100, arrived_ns=start + i * 10 * MS)
    return m, start


def replace(m, *, now=102):
    message = partial.seal(m)
    assert 0 < len(message) <= wire.MAX_TAIL
    assert not m.batch
    state = State.model_validate_json(m.state.model_dump_json())
    original = partial.checkpoint(state)
    fresh = Monitor.for_datagrams(state, now)
    fresh.tail = partial.read(message, original)
    assert fresh.tail is not None
    return fresh, message


@pytest.mark.parametrize("scope", [ONION, WEB])
@pytest.mark.parametrize("count", [1, 5, 19])
def test_slow_purchase_group_preserves_counts_but_not_authorization(scope, count):
    m, start = old(scope, count)
    fresh, msg = replace(m)
    assert not any(w in msg for w in (b"cookie", b"api", b"190>", b"panicless:", b"role"))
    assert fresh.state.discarded == count
    assert fresh.state.survey.recovering == 20
    assert fresh.snapshot(102).total == count
    for i in range(count + 1, 21):
        fresh.receive(frame(i), 102, arrived_ns=start + i * 10 * MS)
        s = fresh.snapshot(102)
        assert s.total == i and not s.state.discarded
        assert s.minute == i - count
        assert s.state.survey.recovering == 20 - (i - count)
        assert sum(s.state.survey.hours) == i
        assert Snapshot.model_validate_json(s.model_dump_json()) == s
    assert not fresh.tail and fresh.state.groups == fresh.state.gaps == 1
    assert fresh.state.last.values.values["pace"] == pytest.approx(100)
    assert fresh.guard_at is None and not fresh.pulses


@pytest.mark.parametrize("action", ["cooldown", "cartwait", "listwait"])
def test_a_pause_is_counted_once_even_across_another_clean_restart(action):
    m, start = old()
    m.receive(frame(6, action=action, pause=True), 101, arrived_ns=start + 60 * MS)
    fresh, _ = replace(m)
    assert fresh.snapshot(102).paused_total == 1
    fresh.receive(frame(7, action="pall"), 102, arrived_ns=start + 70 * MS)
    assert fresh.snapshot(102).paused_total == 1
    assert fresh.state.discarded == 0 and not fresh.state.paused_total
    fresh, _ = replace(fresh)
    for i in range(8, 22):
        fresh.receive(frame(i), 102, arrived_ns=start + i * 10 * MS)
        s = fresh.snapshot(102)
        assert s.paused_total == 1 and s.state.gaps == 2 and s.total == i - 1
    assert fresh.state.groups == fresh.state.paused_total == 1


@pytest.mark.parametrize(
    "cause",
    ["sequence", "policy", "limit", "earlier", "unknown", "failure", "replacement", "pulse"],
)
def test_a_real_break_cannot_join_partial_groups(cause):
    m, start = old()
    fresh, _ = replace(m)
    stamp = start + 60 * MS
    msg = frame(6)
    if cause == "sequence":
        msg = frame(7)
    if cause == "policy":
        msg = frame(6, mode="s")
    if cause == "limit":
        msg = frame(6, limits=2)
    if cause == "earlier":
        stamp = start
    if cause == "unknown":
        stamp = None
    if cause == "replacement":
        fresh.replace_source()
    if cause == "failure":
        msg = b"invalid"
    if cause == "pulse":
        msg = frame(6, action="pall").replace(b"|200|1|", b"|503|0|")
    fresh.receive(msg, 102, arrived_ns=stamp)
    assert not fresh.tail and fresh.state.discarded >= 5 and len(fresh.batch) <= 1
    assert not fresh.continuous and not fresh.state.groups
    fresh.snapshot(102)


def test_failed_proof_or_expired_frame_cannot_reopen_old_data():
    m, start = old()
    _, msg = replace(m)
    key = partial.checkpoint(m.state)
    for bad in (b"", b"bad", msg + b"bad", b"x" * (wire.MAX_TAIL + 1)):
        assert partial.read(bad, key) is None
    for field, value in (("scope", WEB), ("gaps", 2), ("discarded", 19)):
        other = m.state.model_copy(update={field: value})
        assert partial.read(msg, partial.checkpoint(other)) is None
    data = json.loads(msg)
    for change in (
        {"sequence": 0},
        {"sequence": 2**53},
        {"items": []},
        {"items": data["items"] * 4},
        {"unexpected": True},
        {"first": start + 20 * MS, "last": start},
        {"last": start + 100_000 * MS},
        {"request_read": start},
        {"request_read": start + 100_000 * MS},
        {"request_read": None},
        {"clock_offset": -1},
        {"clock_offset": None},
        {"clock_offset": data["clock_offset"] + 3600 * 10**9},
        {"first": start - 80_000 * MS, "last": start - 70_000 * MS},
    ):
        assert partial.read(json.dumps(data | change).encode(), key) is None


@pytest.mark.parametrize("scope", [ONION, WEB])
def test_another_checkpoint_cannot_lose_a_restored_group_or_its_pauses(scope):
    m, start = old(scope)
    m.receive(frame(6, action="cartwait", pause=True), 101, arrived_ns=start + 60 * MS)
    live, _ = replace(m)
    live.receive(frame(7), 102, arrived_ns=start + 70 * MS)
    assert live.snapshot(102).total == 7 and not live.state.discarded
    checkpoint = live.checkpoint()
    assert live.checkpoint() == checkpoint and b'"items"' not in checkpoint
    stopped = Monitor.for_datagrams(State.model_validate_json(checkpoint), 103)
    assert stopped.snapshot(103).total == stopped.state.discarded == 7
    assert stopped.state.paused_checkouts == 1 and not stopped.batch
    assert live.snapshot(102).paused_checkouts == 1 and not live.state.paused_checkouts
    assert len(live.batch) == 7 and not live.state.discarded
    for i in range(8, 21):
        live.receive(frame(i), 102, arrived_ns=start + i * 10 * MS)
    settled = State.model_validate_json(live.checkpoint())
    assert settled.groups == settled.paused_checkouts == 1 and not settled.discarded


@pytest.mark.parametrize("scope", [ONION, WEB])
@pytest.mark.parametrize("delay", [0, 4])
@pytest.mark.parametrize("gap", [IDLE, IDLE + 1])
def test_heartbeat_does_not_refresh_the_last_customer_on_handover(monkeypatch, scope, delay, gap):
    # A reader may see the last request several seconds after socket arrival.
    # Preserve the read clock for idleness and the kernel clock for pace.
    class Clock:
        now = 1000

        @classmethod
        def monotonic_ns(cls):
            return cls.now * 10**9

    monkeypatch.setattr(partial, "time", Clock)
    monkeypatch.setattr(monitor, "time", Clock)
    plain, moved = (Monitor.for_datagrams(State(scope=scope), Clock.now) for _ in range(2))
    seq = 0

    def send(at, *, action="pall", wait=0):
        nonlocal seq
        Clock.now = 1000 + at
        seq += 1
        data = frame(seq, action=action, pause=action == "cartwait")
        for listener in (plain, moved):
            listener.receive(data, Clock.now, arrived_ns=Clock.monotonic_ns() - wait * 10**9)

    for _ in range(6):
        send(0, action="catalog", wait=delay)
    send(0, action="cartwait", wait=delay)
    for elapsed in range(10, IDLE, 10):
        send(elapsed)
        if elapsed in (120, IDLE - 10):
            moved, _ = replace(moved, now=Clock.now)
    send(IDLE - 1)
    for listener in (plain, moved):
        snapshot = listener.snapshot(Clock.now)
        assert snapshot.last_request == 1000 and snapshot.last_signal == Clock.now
        assert snapshot.partial == 7 and snapshot.minute == 0
        assert snapshot.paused_total == 1 and not snapshot.state.discarded
    send(gap, action="session")
    for listener in (plain, moved):
        snapshot = listener.snapshot(Clock.now)
        assert snapshot.last_request == Clock.now and snapshot.minute == 1
        assert snapshot.total == 8 and snapshot.paused_total == 1
        assert snapshot.partial == (8 if gap == IDLE else 1)
        assert snapshot.state.discarded == (0 if gap == IDLE else 7)
        assert snapshot.state.gaps == (2 if listener is moved else 0)
        assert snapshot.delivery == "live" and not snapshot.state.invalid
        assert snapshot == Snapshot.model_validate_json(snapshot.model_dump_json())


def test_only_clean_ordered_timestamped_groups_can_move():
    for field, value in (
        ("sequence", None),
        ("mode", None),
        ("_start_ns", None),
        ("_request_read_ns", None),
        ("degraded", True),
        ("stale", True),
    ):
        m, _ = old()
        setattr(m, field, value)
        assert not partial.seal(m)
        assert m.state.discarded == 5 and not m.batch
    m, _ = old(n=20)
    assert not partial.seal(m) and not m.state.discarded
