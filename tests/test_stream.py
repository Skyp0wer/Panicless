"""Anonymous input, learn-before/after boundaries, persistence and honest gaps."""

import json
from itertools import repeat

import pytest

from panicless.stream.checkpoint import LIMIT, owner, restore, save
from panicless.stream.model import HISTORY, SCOPE, SIZE, WARMUP, State, measure
from panicless.stream.monitor import IDLE, STALE, Monitor, Snapshot
from panicless.stream.report import dashboard, status
from panicless.stream.signals import ACTIONS, Event, parse


def frame(action="catalog", code=200, upstream=1, ms=8):
    return (
        f"<190>Dec  9 01:02:03 myshop: v1|{action}|{code}|{upstream}|{ms // 1000}.{ms % 1000:03d}"
    ).encode()


def group(n=14, *, status_code=200, upstream=1, ms=10, seconds=19):
    events = [
        parse(frame("catalog" if i < n else "session", status_code, upstream, ms))
        for i in range(SIZE)
    ]
    return measure(events, seconds)


def score(state, n=14, *, continuous=True, **kwargs):
    item = state.score(group(n, **kwargs), state.groups + 1, continuous=continuous)
    assert State.model_validate_json(state.model_dump_json()) == state
    return item


def warm(n=14):
    state = State(scope=SCOPE)
    for i in range(WARMUP):
        row = score(state, n)
        assert row.phase == ("ready" if i == WARMUP - 1 else "learning")
    return state


@pytest.mark.parametrize("action", (*ACTIONS, "pulse"))
def test_parse_only_countable_signal(action):
    assert parse(frame(action, 201, 1, 1234)) == Event(
        action=action, status=201, upstream=True, elapsed_ms=1234
    )


@pytest.mark.parametrize(
    "bad",
    [
        b"cookie",
        frame("unknown"),
        frame("control"),
        frame("skip"),
        frame("/api"),
        frame("", 200),
        frame("home", 600),
        frame("home", 200, 2),
        frame(ms=86_400_001),
        frame() + b"\n",
        frame() + b" vis=example",
        frame().replace(b"myshop:", b"another:"),
        frame().replace(b"v1|", b"v2|"),
        frame().replace(b"Dec", b"a.b"),
        b"0" * 5000,
    ],
)
def test_unrecognized_messages_break_continuity_without_retaining_input(bad):
    with pytest.raises(ValueError):
        parse(bad)
    m = Monitor(State(scope=SCOPE), 100)
    m.receive(frame(), 100)
    m.receive(bad, 101)
    m.receive(frame(), 102)
    s = m.snapshot(102)
    assert s.state.invalid == s.state.gaps == 1 and s.state.discarded == 2
    assert not s.partial and s.delivery == "degraded"
    assert "vis=example" not in s.model_dump_json() + dashboard(s)
    m.receive(frame("pulse"), 103)
    assert m.snapshot(103).delivery == "live"


def test_same_requests_different_histories_and_new_sample_scored_first():
    a, b = warm(), warm(1)
    original = a.initial.model_copy(deep=True)
    assert score(a, 13).phase == "normal"
    assert a.active.mean.values["catalog"] == pytest.approx(13.9)
    assert a.active.variance["catalog"] == pytest.approx(0.09)
    ref = a.active
    for i in range(4):
        shift = score(a, 1)
        assert shift.phase == ("watch" if i == 0 else "alert")
        assert {c.metric for c in shift.changes} == {"session", "catalog"}
        assert next(c for c in shift.changes if c.metric == "catalog").expected == pytest.approx(
            13.9
        )
        assert a.active == ref and a.initial == original
        assert score(b, 1).phase == "normal" and not b.alerts
    assert a.alerts == 1 and a.open_alert
    assert score(a).phase == "recovering" and a.open_alert
    assert score(a).phase == "recovered" and not a.open_alert
    assert a.active == ref and a.excluded == 6
    assert score(a).learned and a.learned == 7 and a.initial == original


def test_cold_outlier_can_be_first_or_last_and_is_not_learned():
    for index in range(WARMUP):
        s = State(scope=SCOPE)
        for i in range(WARMUP):
            score(s, 0 if i == index else 14)
        assert s.learned == 4 and not s.active
        assert s.history[index].phase == "outlier" and s.excluded == 1
        assert not s.history[index].learned
        assert score(s).phase == "ready"
        assert s.initial.mean.values["catalog"] == 14 and not s.alerts


@pytest.mark.parametrize(
    "case", [{"status_code": 503}, {"status_code": 403, "upstream": 0}, {"status_code": 401}]
)
def test_exclude_failures_even_when_cold(case):
    s = State(scope=SCOPE)
    for _ in range(WARMUP + 1):
        assert score(s, **case).phase == "excluded"
    assert not s.candidates and not s.active and s.alerts == 0 and s.learned == 0


@pytest.mark.parametrize(
    ("params", "key"),
    [
        ({"status_code": 500}, "failed"),
        ({"status_code": 403, "upstream": 0}, "edge"),
        ({"status_code": 403}, "rejected"),
        ({"ms": 320}, "latency"),
        ({"seconds": 1.0}, "pace"),
    ],
)
def test_detect_increases_only_after_a_consistent_repeat(params, key):
    s = warm()
    assert score(s, **params).phase == "watch"
    alert = score(s, **params)
    assert alert.phase == "alert" and [c.metric for c in alert.changes] == [key]
    assert not alert.learned and s.learned == 5


def test_one_error_cannot_close_a_pending_alert_or_enter_the_reference():
    s = warm()
    score(s, 1)
    score(s, 1)
    score(s)
    p = group()
    p.values["failed"] = 1.0
    assert s.score(p, 100, continuous=True).phase == "excluded" and s.open_alert
    assert score(s).phase == "recovering"
    assert score(s, continuous=False).phase == "recovering"
    assert score(s).phase == "recovered"
    assert s.learned == 5 and not s.open_alert and s.alerts == 1


def test_unrelated_or_discontinuous_changes_are_not_confirmation():
    s = warm(10)
    assert score(s, 0).phase == "watch"
    assert score(s, 20).phase == "watch"
    assert score(s, 20, continuous=False).phase == "watch"
    assert score(s, 10, ms=800).phase == "watch"
    assert score(s, 10).phase == "normal" and not s.alerts


def test_initial_anchor_limits_gradual_drift_and_history_size():
    s = warm(20)
    for n in (19, 18, 17, 16):
        # Test the original anchor independently of a contiguous 12-group trend.
        for i in range(20):
            assert score(s, n, continuous=i % 10 != 0).phase == "normal"
    assert s.active.mean.values["catalog"] < 16.2
    for _ in range(26):
        row = score(s, 15)
        assert row.changes and all(c.against == "initial" for c in row.changes)
    assert s.alerts == 1 and len(s.history) == HISTORY and s.initial.mean.values["catalog"] == 20
    assert len(s.model_dump_json().encode()) < LIMIT


def test_p90_boundary_and_rate_are_based_on_observed_time():
    batch = [parse(frame(ms=n)) for n in range(1, 21)]
    result = measure(batch, 9.5)
    assert result.values["pace"] == 2 and result.values["latency"] == 18
    for rows, t in [(batch[:-1], 1), (batch, -1), (batch + [batch[0]], 2)]:
        with pytest.raises(ValueError):
            measure(rows, t)


def test_real_time_waiting_live_stale_and_idle():
    m = Monitor(State(scope=SCOPE), 10)
    assert m.snapshot(10).delivery == "waiting"
    m.receive(frame("pulse"), 11)
    assert m.snapshot(11).total == 0 and m.snapshot(11).delivery == "live"
    for i in range(25):
        m.receive(frame(), 12 + i)
    s = m.snapshot(36)
    assert s.total == s.minute == 25 and s.partial == 5 and s.state.groups == 1
    s = m.snapshot(36 + STALE + 1)
    assert s.delivery == "stale" and s.state.gaps == 1 and s.state.discarded == 5
    assert s.total == 25 and s.partial == 0 and "Потеряна связь" in status(s)[1]
    m.receive(frame("pulse"), 110)
    assert m.snapshot(110).minute == 0 and m.snapshot(110).state.gaps == 1
    m.receive(frame(), 111)
    for at in range(121, 132 + IDLE, 10):
        m.receive(frame("pulse"), at)
    idle = m.snapshot(132 + IDLE)
    assert idle.delivery == "live" and not idle.partial and not idle.minute
    assert idle.state.gaps == 1 and idle.state.discarded == 6 and "Ожидаем" in status(idle)[1]


def test_failed_pulse_pauses_learning_and_discards_partial():
    m = Monitor(State(scope=SCOPE), 0)
    for t, f in enumerate([frame(), frame("pulse", 502, 0), *repeat(frame(), 40)]):
        m.receive(f, t)
    s = m.snapshot(42)
    assert s.delivery == "degraded" and s.state.gaps == 1
    assert s.state.discarded == s.total == 41 and not s.state.groups
    m.receive(frame("pulse"), 43)
    m.receive(frame(), 44)
    m.close()
    assert m.state.discarded == 42 and m.dirty


def test_state_round_trip_and_owner_rollback_keep_open_evidence(tmp_path):
    with owner(tmp_path) as path:
        state = restore(path)
        with pytest.raises(BlockingIOError), owner(tmp_path):
            pytest.fail("No concurrent writer")
        with pytest.raises(ValueError):
            state.rollback()
        for i in range(6):
            score(state, 14 if i < 5 else 13)
            save(path, state.model_dump_json().encode())
            assert restore(path) == state
        score(state, 1)
        score(state, 1)
        state.rollback()
        save(path, state.model_dump_json().encode())
        loaded = restore(path)
        assert not path.stat().st_mode & 0o077
        assert loaded.active == loaded.initial and loaded.resets == 1 and loaded.open_alert
        assert loaded.last_alert == state.last and loaded.alerts == 1
        with pytest.raises(ValueError):
            save(path, b"x" * (LIMIT + 1))
        assert restore(path) == loaded


@pytest.mark.parametrize(
    "bad",
    [
        "scope",
        "extra",
        "count",
        "mean",
        "nan",
        "timestamp",
        "history",
        "wrong_kind",
        "duplicate",
        "broken",
        "oversize",
    ],
)
def test_corrupt_or_unrelated_checkpoints_fail_closed(tmp_path, bad):
    doc = warm().model_dump()
    if bad == "scope":
        doc["scope"] = SCOPE.replace("web", "onion")
    if bad == "extra":
        doc["raw"] = "private"
    if bad == "count":
        doc["groups"] = -1
    if bad == "mean":
        del doc["active"]["mean"]["values"]["session"]
    if bad == "nan":
        doc["active"]["variance"]["failed"] = float("nan")
    if bad == "timestamp":
        doc["history"][0]["at"] = 2**63 - 2
    if bad == "history":
        doc["history"] = []
    if bad == "wrong_kind":
        doc["groups"] = "5"
    raw = json.dumps(doc)
    if bad == "duplicate":
        raw = '{"groups":5,' + raw[1:]
    if bad == "broken":
        raw = raw[:12]
    if bad == "oversize":
        raw += " " * LIMIT
    path = tmp_path / "profile.json"
    path.write_text(raw)
    with pytest.raises(ValueError):
        restore(path)
    assert path.read_text() == raw


def test_static_and_live_views_share_the_same_assessment():
    state = warm()
    score(state, 2)
    score(state, 2)
    m = Monitor(state, 80)
    for i in range(SIZE):
        m.receive(frame("session"), 80 + i)
    s = m.snapshot(100)
    assert Snapshot.model_validate_json(s.model_dump_json()) == s
    live = dashboard(s, live=True)
    assert 'href="/?pause=1"' in live and 'href="/snapshot.json"' in live
    assert 'href="/"' in dashboard(s, live=True, paused=True)
    offline = dashboard(s)
    assert "href=" not in offline and "http://" not in offline and "https://" not in offline
    for html in (live, offline):
        assert "Устойчивое отклонение" in html and "Проверка сессии" in html
        assert "default-src 'none'" in html and "<script" not in html and "url(" not in html
    m.storage_ok = False
    assert "Профиль не сохранён" in dashboard(m.snapshot(101))


@pytest.mark.parametrize(
    ("code", "upstream", "number", "reason"),
    [(500, 1, 1, "failed"), (403, 0, 1, "edge"), (401, 1, 5, "rejected")],
)
def test_warn_before_end_of_group_without_premature_statistical_alert(
    code, upstream, number, reason
):
    m = Monitor(warm(), 0)
    for i in range(number):
        m.receive(frame("catalog", code, upstream), i)
    s = m.snapshot(number)
    assert s.hold == reason and s.partial == number and not s.state.alerts
    assert "исключена из обучения" in status(s)[2]
    for i in range(number, SIZE):
        m.receive(frame(), i)
    s = m.snapshot(SIZE)
    assert s.hold is None and not s.state.last.learned


def test_persisted_evidence_must_match_open_state_and_candidates():
    s = warm()
    score(s, 1)
    score(s, 1)
    doc = s.model_dump()
    with pytest.raises(ValueError):
        State.model_validate(doc | {"open_alert": False})
    doc["last_alert"]["at"] += 1
    with pytest.raises(ValueError):
        State.model_validate(doc)
    cold = State(scope=SCOPE)
    score(cold)
    doc = cold.model_dump()
    doc["candidates"][0]["at"] += 1
    with pytest.raises(ValueError):
        State.model_validate(doc)


def rare_point(orders):
    # Distribute the other visits so no second category changes markedly.
    counts = [
        ("orders", orders),
        ("catalog", 10 - orders // 2),
        ("home", 10 - orders + orders // 2),
    ]
    return measure([parse(frame(k)) for k, count in counts for _ in range(count)], 19)


def test_rare_action_needs_one_more_group_for_moderate_increase_only():
    s = State(scope=SCOPE)
    for i in range(5):
        s.score(rare_point(1), i, continuous=True)
    ref = s.active
    for i, n in enumerate([6, 5], 1):
        row = s.score(rare_point(n), 10 + i, continuous=True)
        assert row.phase == "watch" and not row.learned
        assert [(c.metric, c.consecutive, c.required) for c in row.changes] == [("orders", i, 3)]
    assert not s.alerts and s.active == ref
    assert s.score(rare_point(5), 15, continuous=False).phase == "watch"
    assert s.score(rare_point(6), 16, continuous=True).phase == "watch"
    assert s.score(rare_point(5), 17, continuous=True).phase == "alert"
    assert s.open_alert and s.alerts == 1 and s.active == ref
    assert State.model_validate_json(s.model_dump_json()) == s


def test_large_increase_in_rare_activity_still_alerts_after_two_groups():
    s = State(scope=SCOPE)
    for i in range(5):
        s.score(rare_point(1), i, continuous=True)
    assert s.score(rare_point(6), 5, continuous=True).phase == "watch"
    assert s.score(rare_point(7), 6, continuous=True).phase == "alert"


def test_calibration_uses_paired_stable_profiles_and_fixed_shift_targets():
    from bench.calibration import ACTIONS, MIXES, compare, shifted

    for mix in MIXES:
        assert len(mix) == len(ACTIONS) and sum(mix) == 100
        expected = shifted(mix, 50)
        assert expected[ACTIONS.index("session")] == 50
        assert sum(expected) == pytest.approx(100)
    result = compare(range(3), stable=60, repeats=2)
    assert result == compare(range(3), stable=60, repeats=2)
    assert result["trials_per_target"] == 6 and result["stable_groups"] == 180
    assert result["current"]["detected"][70] == result["pair"]["detected"][70] == 6


def test_feedback_survives_restart_but_never_changes_a_score(tmp_path):
    from panicless.stream.model import VALID_FOR, Decision

    state = warm()
    score(state, 1)
    alert = score(state, 1)
    before = state.model_dump()
    decision = Decision(scope=SCOPE, index=alert.index, reason="exercise")
    assert state.review(decision, 7) and not state.review(decision, 8)
    assert state.model_dump() == before | {"reviews": state.model_dump()["reviews"]}
    with pytest.raises(ValueError):
        state.review(decision.model_copy(update={"reason": "incident"}), 8)
    path = tmp_path / "profile.json"
    save(path, state.model_dump_json().encode())
    loaded = restore(path)
    assert loaded == state
    score(loaded)
    score(loaded)
    watch = score(loaded, 2)
    assert loaded.neighbor(watch, 10) == state.reviews[0]
    assert loaded.neighbor(watch, 7 + VALID_FOR) is None
    other = score(loaded, 1)
    assert loaded.alerts == 2 and loaded.open_alert and other.phase == "alert"
    assert loaded.active == state.initial
    assert "Похоже на группу № 7" in dashboard(Monitor(loaded, 11).snapshot(11))
    loaded.review(Decision(scope=SCOPE, index=other.index, reason="incident"), 11)
    assert loaded.neighbor(score(loaded, 1), 12) is None  # conflicting labels


def test_review_targets_only_a_confirmed_group_in_its_source():
    from panicless.stream.model import ONION_SCOPE, Decision

    state = warm()
    score(state, 1)
    score(state, 1)
    for scope, index in [(ONION_SCOPE, 7), (SCOPE, 6), (SCOPE, 8), (SCOPE, 1)]:
        with pytest.raises(ValueError):
            state.review(Decision(scope=scope, index=index, reason="sale"), 8)
    state.review(Decision(scope=SCOPE, index=7, reason="sale"), 8)
    for change in ({"scope": ONION_SCOPE}, {"last_alert": None}, {"alerts": 0}):
        with pytest.raises(ValueError):
            State.model_validate(state.model_dump() | change)
    assert state.neighbor(score(state, 4), 9) is None
    assert state.neighbor(score(state, 1, status_code=500), 10) is None
    assert state.neighbor(score(state), 11) is None


def test_feedback_retains_only_bounded_aggregate_memory():
    from panicless.stream.model import MAX_REVIEWS, Decision

    state = warm()
    score(state, 1)
    for _ in range(MAX_REVIEWS * 2):
        row = score(state, 1)
        state.review(Decision(scope=SCOPE, index=row.index, reason="unresolved"), row.at)
    assert len(state.reviews) == MAX_REVIEWS
    assert state.neighbor(score(state, 1), state.groups) is None
    assert len(state.model_dump_json()) < LIMIT
