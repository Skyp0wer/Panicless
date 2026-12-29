"""Cooldown frames are a subset of edge refusals, never anonymous guest identities."""

import shutil
import subprocess
from pathlib import Path

import pytest

from examples.myshop.live.traffic.proof import PauseCheck
from panicless.stream.checkpoint import restore, save
from panicless.stream.model import ONION_SCOPE, SCOPE, SIZE, State
from panicless.stream.monitor import STALE, Monitor, Snapshot
from panicless.stream.report import dashboard
from panicless.stream.signals import Cooldown, Event, parse

PREFIX = b"<190>Dec 26 13:02:09 myshop: v1|"
PAUSE = PREFIX + b"cooldown|429|0|0.001"
CATALOG = PREFIX + b"catalog|200|1|0.002"
ENABLED = PREFIX + b"guardon|200|1|0.003"


@pytest.mark.parametrize("module", ["export_guard.mjs", "handoff.mjs"])
def test_policy_clock_and_isolation_in_javascript(module):
    if not (node := shutil.which("node")):
        pytest.skip("Optional Node.js test. Docker traffic-test also checks the deployed module.")
    subprocess.run([node, str(Path(__file__).with_name(module))], check=True, timeout=10)


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE])
def test_pause_visible_at_once_and_counted_only_once_after_restart(scope, tmp_path):
    m = Monitor(State(scope=scope), 10)
    m.receive(ENABLED, 10)
    m.receive(PAUSE, 11)
    assert isinstance(parse(PAUSE), Cooldown)
    sample = m.snapshot(11)
    assert sample.guard and sample.state.paused_exports == 0
    assert sample.paused_exports == sample.paused_pending == sample.recent.paused_exports == 1
    assert sample.recent.actions == {"export": 1}
    assert sample.hold == "edge"
    assert "Автопауза экспорта CSV · включена" in dashboard(sample)
    assert Snapshot.model_validate_json(sample.model_dump_json()) == sample
    # A generic edge 429, an application 429 and a role denial are NOT guard events.
    for raw in [b"export|429|0", b"export|429|1", b"export|403|1"]:
        m.receive(PREFIX + raw + b"|0.003", 12)
    for _ in range(SIZE - 4):
        m.receive(CATALOG, 13)
    sample = m.snapshot(14)
    assert sample.paused_exports == sample.state.paused_exports == 1
    assert not sample.partial and not sample.paused_pending
    assert (sample.recent.edge, sample.recent.rejected) == (2, 2)
    assert sample.state.last.phase == "excluded"
    m.receive(PAUSE, 15)
    m.close()
    assert m.state.paused_exports == 2 and m.state.discarded == 1
    path = tmp_path / "profile.json"
    save(path, m.state.model_dump_json().encode())
    restarted = Monitor(restore(path, scope), 16).snapshot(16)
    assert restarted.paused_exports == 2 and restarted.recent.paused_exports == 0
    assert restarted.guard is None
    assert "нет свежих данных" in dashboard(restarted)


def test_guard_pulse_expires_even_when_regular_requests_continue():
    m = Monitor(State(scope=SCOPE), 10)
    m.receive(ENABLED, 10)
    m.receive(CATALOG, 21)
    m.receive(CATALOG, 42)
    sample = m.snapshot(10 + STALE + 1)
    assert sample.delivery == "live" and sample.guard is None
    m.receive(ENABLED.replace(b"on", b"off"), 48)
    sample = m.snapshot(48)
    assert sample.guard is False and sample.total == 2
    assert "Автопауза экспорта CSV · выключена" in dashboard(sample)
    m.receive(ENABLED.replace(b"200", b"503"), 49)
    m.receive(PAUSE, 50)
    sample = m.snapshot(50)
    assert sample.guard is None and sample.delivery == "degraded"
    assert sample.paused_exports == 1 and sample.state.discarded == 3
    assert sample.state.learned == 0


@pytest.mark.parametrize("code", [b"cooldown|403|0", b"cooldown|429|1", b"cooldown|200|1"])
def test_unproven_pauses_are_invalid(code):
    with pytest.raises(ValueError):
        parse(PREFIX + code + b"|0.002")


def test_regular_input_cannot_claim_edge_decisions_or_use_session_data():
    m = Monitor(State(scope="app.web." + "a" * 64), 100)
    for action in (
        "guardon",
        "guardoff",
        "cooldown",
        "pall",
        "pcsv",
        "pnone",
        "porders",
        "cartwait",
        "listwait",
    ):
        with pytest.raises(ValueError):
            Event(action=action, status=200, upstream=True, elapsed_ms=1)
    m.receive(CATALOG, 101)
    sample = m.snapshot(101)
    assert "Автопауза" not in dashboard(sample)
    data = sample.model_dump()
    for change in (
        dict(guard=True),
        dict(orders_guard=False),
        dict(paused_pending=1),
        dict(order_reads_pending=1),
        dict(checkouts_pending=1),
    ):
        with pytest.raises(ValueError):
            Snapshot.model_validate(data | change)
    with pytest.raises(ValueError):
        State.model_validate(m.state.model_dump() | dict(discarded=1, paused_exports=1))


@pytest.mark.parametrize(
    "change",
    [
        dict(denials=[403] * 2),
        dict(independent=429),
        dict(guest=429),
        dict(retry_after=[15, 15]),
        dict(retry_after=[16, 1]),
        dict(manager=[200, 429]),
        dict(checkout=429),
        dict(restored=429),
        dict(cookie="x"),
    ],
)
def test_incomplete_or_private_docker_evidence_rejected(change):
    fields = dict(
        denials=[403] * 3,
        retry_after=[15, 13],
        independent=403,
        guest=401,
        manager=[200, 200],
        checkout=201,
        restored=403,
    )
    assert PauseCheck.model_validate(fields).model_dump() == fields
    with pytest.raises(ValueError):
        PauseCheck.model_validate(fields | change)


def numbered(raw, index):
    return raw.replace(b"v1|", b"v2|") + f"|{index}".encode()


@pytest.mark.parametrize("next_serial", [1, 21, 1000000])
def test_gapped_or_restarted_delivery_cannot_train_a_mixed_group(next_serial):
    m = Monitor(State(scope=SCOPE), 0)
    for i in range(1, SIZE):
        m.receive(numbered(CATALOG, i), i)
    m.receive(numbered(PAUSE, next_serial), 20)
    sample = m.snapshot(20)
    assert sample.sequenced and sample.total == SIZE
    assert sample.state.gaps == 1 and sample.state.discarded == SIZE - 1
    assert not sample.state.groups and sample.partial == 1 and sample.paused_exports == 1
    for i in range(1, SIZE):
        m.receive(numbered(CATALOG, next_serial + i), 20 + i)
    sample = m.snapshot(40)
    assert sample.state.groups == 1 and sample.state.paused_exports == 1
    assert sample.state.last.phase == "excluded"
    assert sample.state.learned == 0
    assert "sequence" not in sample.state.model_dump_json()


def test_duplicate_packet_and_wrong_version_are_not_observations():
    m = Monitor(State(scope=SCOPE), 0)
    m.receive(numbered(CATALOG, 10), 1)
    m.receive(numbered(CATALOG, 10), 2)
    s = m.snapshot(3)
    assert s.state.invalid == s.state.gaps == 1 and s.total == 1
    assert s.delivery == "degraded"
    for frame in [CATALOG + b"|1", numbered(CATALOG, 0), numbered(CATALOG, 2**53)]:
        with pytest.raises(ValueError):
            parse(frame)


def test_pulse_is_part_of_delivery_sequence_but_never_a_customer_request():
    m = Monitor(State(scope=SCOPE), 0)
    m.receive(numbered(ENABLED, 100), 0)
    m.receive(numbered(CATALOG, 101), 1)
    m.receive(numbered(ENABLED, 102), 2)
    assert m.snapshot(2).total == 1 and not m.state.gaps
    m.receive(numbered(ENABLED, 106), STALE + 10)
    assert m.state.gaps == 1 and m.state.discarded == 1


def test_buyer_timings_require_two_compatible_complete_histories():
    from bench.buyers import Sample, agree, totals

    m = Monitor(State(scope=SCOPE), 1)
    m.receive(numbered(ENABLED.replace(b"guardon", b"pall"), 60), 1)
    data = totals(m.snapshot(2))
    assert agree(data, 0, True) and not agree(data, 0, False)
    filled = data | dict(requests=120)
    assert agree(filled, 1, True)
    for change in (
        dict(orders_guard=False),
        dict(gaps=1),
        dict(requests=119),
        dict(paused=1),
        dict(sequenced=False),
    ):
        assert not agree(filled | change, 1, True)
    timings = list(range(1, 21))
    valid = dict(active=True, checkout_ns=timings, export_ns=timings)
    assert Sample(durations_ns=timings, **valid).p95() == 19 / 1e6
    with pytest.raises(ValueError):
        Sample(durations_ns=timings[:-1], **valid)


def test_customer_timings_keep_outliers_but_exclude_the_fixed_warmup():
    from bench.buyers import PAIRS, timings

    runs = [
        dict(
            mode=mode,
            pair=i,
            durations_ns=[500 if i == 0 else 200] * 20,
            checkout_ns=[100] * 20,
            export_ns=[10, 30] * 10,
        )
        for i in range(PAIRS + 1)
        for mode in ("on", "off")
    ]
    runs[-1]["durations_ns"][0] = 300
    stats = timings(runs)
    assert stats["off"]["visit"]["max_ms"] == 300 / 1e6
    assert stats["on"]["checkout"]["count"] == 20 * PAIRS
    assert stats["on"]["viewer_403"]["median_ms"] == 10 / 1e6
    assert stats["on"]["manager_200"]["median_ms"] == 30 / 1e6
    with pytest.raises(ValueError):
        timings(runs[:-1])


def test_audit_scan_retries_an_inflight_tail_and_rejects_bad_evidence(tmp_path, monkeypatch):
    from examples.myshop.live import check_shop

    path = tmp_path / "audit.jsonl"
    complete = b'{"id":"a"}\n'
    path.write_bytes(complete + b'{"id":')
    calls = []

    def finish(_):
        calls.append(True)
        with path.open("ab") as out:
            out.write(b'"b"}\n')

    monkeypatch.setattr(check_shop.time, "sleep", finish)
    assert check_shop.audit_entry("a", path) == {"id": "a"}
    assert calls == [True]
    assert check_shop.audit_entry("b", path) == {"id": "b"}
    monkeypatch.setattr(check_shop.time, "sleep", lambda _: None)
    for raw in [complete + b"{", complete + complete, b"{}\n", b"?\n", b"", b"x" * 2048]:
        path.write_bytes(raw)
        with pytest.raises(ValueError):
            check_shop.audit_entry("a", path)
    path.write_bytes(complete)
    with pytest.raises(ValueError):
        check_shop.audit_entry("b", path)


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE])
def test_three_categories_are_distinct_durable_and_not_generic_429(scope, tmp_path):
    m = Monitor(State(scope=scope), 1)
    events = [
        b"pall|200|1",
        b"cartwait|429|0",
        b"listwait|429|0",
        b"cooldown|429|0",
        b"orders|429|0",
        b"checkout|429|1",
        b"orders|401|1",
        b"checkout|422|1",
    ]
    for i, raw in enumerate(events, 1):
        m.receive(numbered(PREFIX + raw + b"|0.002", i), i)
    s = m.snapshot(9)
    assert (s.guard, s.orders_guard) == (True, True)
    assert s.paused_total == s.recent.paused_total == 3
    assert s.paused_pending == s.order_reads_pending == s.checkouts_pending == 1
    assert s.recent.actions == dict(export=1, checkout=3, orders=3)
    assert s.total == s.minute == s.partial == 7
    assert (s.recent.edge, s.recent.rejected) == (4, 3)
    assert not s.state.paused_total
    html = dashboard(s)
    for label in ("Список заказов", "Повтор заявки", "Экспорт CSV", "Автопауза заказов · включена"):
        assert label in html
    assert Snapshot.model_validate_json(s.model_dump_json()) == s
    for changes in (dict(guard=None), dict(checkouts_pending=0), dict(order_reads_pending=6)):
        with pytest.raises(ValueError):
            Snapshot.model_validate(s.model_dump() | changes)
    for changes in (dict(edge=2), dict(actions=dict(export=1, orders=6))):
        with pytest.raises(ValueError):
            Snapshot.model_validate(s.model_dump() | dict(recent=s.recent.model_dump() | changes))
    for i in range(9, 22):
        m.receive(numbered(CATALOG, i), i)
    s = m.snapshot(22)
    assert s.total == SIZE and not s.partial
    assert s.state.paused_total == s.paused_total == 3
    assert not s.state.last.learned
    # A partial group must count exactly once when interrupted.
    m.receive(numbered(PREFIX + b"cartwait|429|0|0.001", 22), 23)
    m.close()
    path = tmp_path / "profile.json"
    save(path, m.state.model_dump_json().encode())
    saved = Monitor(restore(path, scope), 24).snapshot(24)
    assert saved.paused_exports == saved.paused_order_reads == 1 and saved.paused_checkouts == 2
    assert saved.paused_total == 4 and not saved.recent.paused_total
    assert saved.guard is None and saved.orders_guard is None


@pytest.mark.parametrize(
    "marker,expected",
    [
        (b"guardon", (True, None)),
        (b"guardoff", (False, None)),
        (b"pcsv", (True, False)),
        (b"porders", (False, True)),
        (b"pnone", (False, False)),
        (b"pall", (True, True)),
    ],
)
def test_independent_switches_and_legacy_frames_expire_together(marker, expected):
    m = Monitor(State(scope=SCOPE), 10)
    m.receive(ENABLED.replace(b"guardon", marker), 10)
    sample = m.snapshot(12)
    assert (sample.guard, sample.orders_guard) == expected and sample.total == 0
    m.receive(CATALOG, 35)
    sample = m.snapshot(11 + STALE)
    assert sample.delivery == "live" and sample.guard is None and sample.orders_guard is None
    m.receive(ENABLED.replace(b"guardon", marker).replace(b"200", b"503"), 50)
    m.receive(PREFIX + b"listwait|429|0|0.001", 51)
    sample = m.snapshot(52)
    assert sample.delivery == "degraded" and sample.paused_order_reads == 1
    assert sample.recent.paused_total == 1 and sample.state.discarded == 2
    assert not sample.partial and not sample.state.learned


@pytest.mark.parametrize("marker", [b"listwait", b"cartwait"])
@pytest.mark.parametrize("code", [b"429|1", b"404|0", b"200|1", b"403|0"])
def test_order_pauses_require_private_edge_marker_and_matching_result(marker, code):
    with pytest.raises(ValueError):
        parse(PREFIX + marker + b"|" + code + b"|0.004")
