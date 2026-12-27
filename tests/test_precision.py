"""Distinguish a brief borderline run from a sustained shift without changing access."""

import pytest

from bench.calibration import Dev2
from bench.rhythm import point
from panicless.stream.checkpoint import restore, save
from panicless.stream.model import ONION_SCOPE, SCOPE, SIZE, Change, State
from panicless.stream.trend import PREVIOUS_MAX, SHORT_MAX, SPAN, Evidence


def visit(checks):
    # A complete successful MyShop order and 15 reads, like journey.visit.
    row = point("catalog", 13 - checks)
    row.values.update(session=checks, home=2, login=1, logout=1, orders=1, checkout=1, export=1)
    return type(row).model_validate(row.model_dump())


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE, "app.onion." + "a" * 64])
def test_short_burst_self_clears_and_three_consecutive_visits_still_alert(scope):
    previous = Dev2(scope=scope)
    current = State(scope=scope)
    for i, n in enumerate([3] * 5 + [9, 9], 1):
        for model in (previous, current):
            model.score(visit(n), i, continuous=True)
    assert previous.alerts == 1
    assert [r.phase for r in current.history[-2:]] == ["watch", "watch"]
    assert current.active == current.initial and not current.alerts
    burst = current.last.changes
    assert len(burst) == 1 and burst[0].metric == "session" and burst[0].required == 3
    assert current.score(visit(3), 8, continuous=True).phase == "normal"
    for i, phase in enumerate(["watch", "watch", "alert"], 9):
        assert current.score(visit(9), i, continuous=True).phase == phase
    assert current.alerts == 1 and current.learned == 6 and not current.paused_total


@pytest.mark.parametrize("against", ["initial", "adaptive"])
@pytest.mark.parametrize(
    "metric,expected,observed,limit,required",
    [
        ("session", 3, 9, 8, 3),
        ("catalog", 11, 3, 4, 3),
        ("session", 3, 10, 8, 2),
        ("catalog", 11, 1, 4, 2),
        ("checkout", 0, 4, 3, 2),
        ("edge", 1, 5, 4, 2),
        ("failed", 1, 5, 4, 2),
        ("rejected", 2, 7, 6, 2),
        ("pace", 2, 7, 6, 2),
        ("latency", 50, 151, 150, 2),
    ],
)
def test_wait_only_for_borderline_action_counts(
    against, metric, expected, observed, limit, required
):
    change = Change(
        metric=metric, expected=expected, observed=observed, limit=limit, against=against
    )
    assert change.required == required


def exercise_noise(model):
    # +/-1 check is routine. Twelve groups just over the old symmetric
    # boundary are insufficient evidence of an unusual increase here.
    for i in range(SHORT_MAX + SPAN):
        model.score(point("catalog", SIZE - (1 if i % 2 else 3)), i + 1, continuous=True)
    for _ in range(SPAN):
        model.score(point("catalog", SIZE - 4), model.groups + 1, continuous=True)
    return model


def test_read_old_proof_with_its_original_boundaries_but_do_not_repeat_alert(tmp_path):
    old = exercise_noise(Dev2(scope=SCOPE))
    current = exercise_noise(State(scope=SCOPE))
    assert old.alerts == 1 and old.last.phase == "alert"
    assert not current.alerts and current.last.phase == "normal"
    stored = old.model_dump_json().replace(',"refined":false', "")
    assert '"refined"' not in stored
    path = tmp_path / "profile.json"
    save(path, stored.encode())
    loaded = restore(path, SCOPE)
    assert loaded.last == old.last and loaded.open_alert
    for change in loaded.last.changes:
        proof = change.support
        assert proof.groups == PREVIOUS_MAX and not proof.refined
        with pytest.raises(ValueError):
            Evidence.model_validate(proof.model_dump() | dict(refined=True))


def test_longer_reference_is_bounded_and_new_evidence_survives_reload(tmp_path):
    model = State(scope=SCOPE)
    for i in range(SHORT_MAX + SPAN):
        model.score(point("catalog", 10), i + 1, continuous=True)
    for _ in range(SPAN):
        model.score(point("catalog", 9), model.groups + 1, continuous=True)
    assert model.open_alert and model.alerts == 1
    proof = model.last.changes[0].support
    assert proof.refined and proof.groups == SHORT_MAX
    with pytest.raises(ValueError):
        Evidence.model_validate(proof.model_dump(exclude={"refined"}))
    path = tmp_path / "proof.json"
    save(path, model.model_dump_json().encode())
    assert restore(path, SCOPE) == model
