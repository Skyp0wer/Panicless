"""Independent shifts and small-sample noise, with bounded and verifiable evidence."""

import json
from random import Random

import pytest

from bench.calibration import MIXES, Previous, compare, draw, shifted
from bench.rhythm import point
from panicless.stream.checkpoint import LIMIT, restore, save
from panicless.stream.model import ONION_SCOPE, SCOPE, SIZE, Decision, State
from panicless.stream.monitor import Monitor
from panicless.stream.report import dashboard
from panicless.stream.trend import LAG, MAX_BASE, MIN_BASE, SPAN, WIDE, WIDE_MAX


def advance(s, count, value, *, continuous=True):
    return [
        s.score(point("catalog", value), s.groups + 1, continuous=continuous or i > 0)
        for i in range(count)
    ]


def regular(scope=SCOPE):
    state = State(scope=scope)
    advance(state, MIN_BASE, 10)
    return state


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE, "app.web." + "a" * 64])
@pytest.mark.parametrize("shift", [9, 11])
def test_one_action_of_twenty_in_both_directions(scope, shift):
    s = regular(scope)
    old = Previous(scope=scope)
    advance(old, MIN_BASE, 10)
    assert all(w.phase == "normal" for w in advance(old, SPAN, shift))
    assert all(w.phase == "normal" for w in advance(s, SPAN - 1, shift))
    assert not s.alerts
    profile = s.active
    row = advance(s, 1, shift)[0]
    assert row.phase == "alert" and s.alerts == 1 and not row.learned
    assert {c.metric for c in row.changes} == {"catalog", "session"}
    for c in row.changes:
        assert c.against == "sustained" and c.expected == 10
        assert c.support.recent == [c.observed] * SPAN and c.support.groups == MIN_BASE
        assert c.support.average == c.limit
    assert s.trend.base == [[0, 10, 10, 0, 0, 0, 0, 0, 0]] * MIN_BASE
    assert s.review(Decision(scope=scope, index=row.index, reason="sale"), row.at)
    assert all(w.phase == "alert" for w in advance(s, 25, shift))
    assert s.active == profile and s.alerts == 1 and not s.paused_exports
    assert s.neighbor(s.last, s.groups) == s.reviews[0]
    assert [w.phase for w in advance(s, 2, 10)] == ["recovering", "recovered"]
    assert s.active == profile and not s.open_alert and not s.trend.streak
    assert all(w.phase == "normal" for w in advance(s, 2 * SPAN, 10))
    assert len(s.trend.base) == MIN_BASE + SPAN
    assert State.model_validate_json(s.model_dump_json()) == s
    html = dashboard(Monitor(s, 100).snapshot(100))
    assert "в среднем за 12 групп" in html and "Раньше 50% (групп в эталоне 24)" in html


def test_a_step_in_a_noisy_reference_is_not_a_shift_in_a_regular_one():
    s = State(scope=SCOPE)
    for i in range(MAX_BASE + SPAN):
        advance(s, 1, 8 if i % 2 else 12)
    assert all(w.phase == "normal" for w in advance(s, SPAN, 9))
    assert not s.open_alert and len(s.trend.base) == MAX_BASE
    assert len(s.model_dump_json().encode()) < LIMIT


@pytest.mark.parametrize("pattern", [[9, 11] * 6, [10] * 10 + [7, 7], [9] * 11 + [10]])
def test_single_spike_reversal_or_partial_shift_does_not_confirm(pattern):
    s = regular()
    for n in pattern:
        advance(s, 1, n)
    assert not s.alerts and not s.paused_exports


def test_contiguous_slow_drift_is_detected_before_the_initial_anchor():
    s = State(scope=SCOPE)
    advance(s, 5, 20)
    rows = [w for n in (19, 18, 17, 16) for w in advance(s, 20, n)]
    first = next(w for w in rows if w.phase == "alert")
    assert all(c.against == "sustained" for c in first.changes)
    assert s.initial.mean.values["catalog"] == 20
    assert s.alerts == 1 and s.open_alert
    assert all(w.phase == "alert" for w in advance(s, 26, 15))
    assert len(s.model_dump_json().encode()) < LIMIT


@pytest.mark.parametrize("cause", ["edge", "failed", "rejected", "gap", "restart", "rollback"])
def test_disjoint_or_unreliable_groups_never_confirm(cause, tmp_path):
    s = regular()
    advance(s, SPAN, 10)
    advance(s, SPAN - 1, 9)
    if cause == "restart":
        path = tmp_path / "profile.json"
        save(path, s.model_dump_json().encode())
        s = restore(path)
    elif cause == "rollback":
        s.rollback()
        assert not s.trend.base and not s.trend.streak
    elif cause != "gap":
        error = point("catalog", 9)
        error.values[cause] = 1.0
        s.score(error, s.groups + 1, continuous=True)
        assert not s.trend.streak
    advance(s, 1, 9, continuous=cause not in ("gap", "restart"))
    assert not s.alerts and s.trend.streak == 1
    assert State.model_validate(s.model_dump()) == s


def test_legacy_state_and_malformed_sustained_evidence():
    s = regular()
    old = s.model_dump(exclude={"trend", "paused_exports"})
    assert not State.model_validate(old).trend.base
    advance(s, SPAN, 9)
    for invalid in ("recent", "total", "squares", "limit", "missing", "base", "streak"):
        data = s.model_dump()
        for row in (data["last_alert"], data["history"][-1]):
            change = row["changes"][0]
            if invalid == "recent":
                change["support"]["recent"][3] += 1
            if invalid == "total":
                change["support"]["total"] += 1
            if invalid == "squares":
                change["support"]["squares"] = 0
            if invalid == "limit":
                change["limit"] += 0.1
            if invalid == "missing":
                del change["support"]
        if invalid == "base":
            data["trend"]["base"][0][0] = 1
        if invalid == "streak":
            data["trend"]["streak"] = SPAN + 1
        with pytest.raises(ValueError):
            State.model_validate(data)


def test_lagged_reference_and_proofs_survive_variable_traffic():
    rng = Random(862)
    for weights in MIXES:
        s = State(scope=SCOPE)
        for i in range(400):
            target = weights if i % 80 < 60 else shifted(weights, 50)
            s.score(draw(rng, target), i + 1, continuous=True)
            if s.last.phase == "alert":
                payload = s.model_dump_json()
                assert State.model_validate(json.loads(payload)) == s
                assert len(payload.encode()) < LIMIT
        assert s.alerts


def test_shift_improves_detection_on_reproducible_paired_histories():
    data = compare(range(45, 54), stable=250, repeats=5)
    previous, current = data["previous"], data["current"]
    assert current["detected"][30] > previous["detected"][30]
    assert all(current["detected"][n] >= previous["detected"][n] for n in (50, 70))
    assert current["stationary_alerts"] <= previous["stationary_alerts"] + 1
    assert SIZE == 20


def varying(state, count, center=2):
    rows = []
    for _ in range(count):
        checks = center + (-1, 1, 1, -1)[state.groups % 4]
        rows.extend(advance(state, 1, SIZE - checks))
    return rows


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE, "app.web." + "a" * 64])
@pytest.mark.parametrize("center", [1, 3])
def test_variable_order_mix_detected_by_disjoint_long_history(scope, center):
    s = State(scope=scope)
    varying(s, MAX_BASE + SPAN)
    assert not s.alerts and len(s.trend.trail) == LAG
    assert len(s.trend.base) == MAX_BASE
    rows = varying(s, WIDE, center)
    assert all(w.phase == "normal" for w in rows[:SPAN])
    assert s.open_alert and s.alerts == 1
    change = next(c for c in s.last.changes if c.metric == "session")
    assert change.direction == ("session", center > 2)
    assert change.expected == 2 and change.support.average == center
    assert change.support.groups == WIDE_MAX and len(change.support.recent) == WIDE
    assert change.support.squares == WIDE_MAX * 5
    assert change.observed == center - 1
    assert State.model_validate_json(s.model_dump_json()) == s
    assert len(s.model_dump_json().encode()) < LIMIT
    assert "в среднем за 80 групп" in dashboard(Monitor(s, 100).snapshot(100))
    assert s.review(Decision(scope=scope, index=s.last.index, reason="sale"), s.last.at)
    assert s.reviews[-1].directions["session"] == (center > 2)
    assert "recovered" in [w.phase for w in varying(s, 16)]
    assert not s.open_alert and not s.trend.trail and s.alerts == 1


def test_long_window_loses_continuity_and_requires_valid_evidence():
    s = State(scope=SCOPE)
    varying(s, MAX_BASE + SPAN)
    candidate = s.model_copy(deep=True)
    varying(candidate, 60, 3)
    assert not candidate.alerts and candidate.trend.trail
    advance(candidate, 1, 18, continuous=False)
    assert not candidate.trend.trail
    varying(candidate, 20, 3)
    assert not candidate.alerts
    noisy = s.model_copy(deep=True)
    held = point("catalog", 18)
    held.values["rejected"] = 1
    noisy.score(held, noisy.groups + 1, continuous=True)
    assert not noisy.trend.trail and not noisy.trend.streak
    noisy.rollback()
    assert not noisy.trend.base
    varying(s, WIDE, 3)
    full = s.model_dump()
    for change in ("trail", "window", "groups", "evidence", "consistency"):
        bad = s.model_dump()
        if change == "trail":
            bad["trend"]["trail"][-1] = bad["trend"]["trail"][-2]
        elif change == "consistency":
            bad["trend"]["streak"] = 0
        else:
            for row in (bad["last_alert"], bad["history"][-1]):
                proof = row["changes"][0]["support"]
                if change == "window":
                    proof["recent"].pop()
                elif change == "groups":
                    proof["groups"] = MIN_BASE
                elif change == "evidence":
                    proof["recent"][-14] += 1
        with pytest.raises(ValueError):
            State.model_validate(bad)
    assert State.model_validate(full) == s


def test_first_alert_needs_direct_confirmation_of_injected_direction():
    from bench.calibration import first_alert
    from bench.weak import compare as compare_weak

    s = regular()
    assert first_alert(s, [point("catalog", 1)] * 2) == (2, True)
    assert first_alert(s, [point("catalog", 19)] * 2) == (2, False)
    assert first_alert(s, [point("catalog", 10)] * 3) is None
    assert s.last.index == MIN_BASE and not s.alerts
    trial = compare_weak(range(2), stable=280, repeats=2)
    assert trial["trials_per_arm"] == 4 and trial["stable_groups"] == 560
    for metric, counts in trial["paired"].items():
        assert sum(counts.values()) == trial["trials_per_arm"]
        for version in ("dev2", "current"):
            count = trial[version][metric]
            if metric == "direct":
                count = count[80]
            assert counts["both"] + counts[version + "_only"] == count
    for name in ("previous", "dev2", "current"):
        data = trial[name]
        assert list(data["direct"]) == [12, 40, 80]
        assert 0 <= data["unchanged"] <= 4
        for h in (12, 40, 80):
            assert 0 <= data["direct"][h] <= data["detected"][h] <= 4


def test_shop_series_requires_every_order_and_the_right_signal():
    from bench.weak_shop import BASE, BATCH, SHIFT, check_batch, verify_change
    from panicless.stream.model import measure
    from panicless.stream.signals import Event

    s = State(scope=SCOPE)
    for i in range(BASE + SHIFT):
        checks = (1, 3, 3, 1)[i % 4] + (i >= BASE)
        actions = (
            ["home"] * 2
            + ["session"] * checks
            + ["catalog"] * (13 - checks)
            + ["login", "checkout", "orders", "export", "logout"]
        )
        batch = [Event(action=k, status=200, upstream=True, elapsed_ms=8) for k in actions]
        s.score(measure(batch, 1), i + 1, continuous=i > 0)
        if (i + 1) % BATCH == 0:
            sample = Monitor(s, i).snapshot(i)
            check_batch(sample, (i + 1) // BATCH, shifted=i >= BASE)
            if i + 1 == BASE:
                with pytest.raises(ValueError):
                    verify_change(sample)
    proof = verify_change(sample)
    assert proof.expected == 2 and proof.average == 3
    assert len(sample.model_dump_json().encode()) <= LIMIT
    sample.state.last.values.values["checkout"] = 0
    with pytest.raises(ValueError):
        check_batch(sample, (BASE + SHIFT) // BATCH, shifted=True)
