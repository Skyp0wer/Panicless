import pytest

from bench.rhythm import DAY, EVENING, point, replay
from panicless.stream.checkpoint import LIMIT
from panicless.stream.model import DAYS, PER_DAY, SCOPE, SECONDS, State
from panicless.stream.monitor import Monitor
from panicless.stream.report import dashboard


@pytest.mark.parametrize("ingress", ["web", "onion"])
def test_temporal_holdout_distinguishes_recurring_and_new_mix(ingress):
    result = replay(ingress)
    assert result["history_groups"] == 330
    for branch, same in [("recurring", 14), ("different", 0)]:
        assert result[branch] == {
            "period": {"hour": 18, "days": 14, "similar": same},
            "new_alerts": 1,
            "old_label": False,
            "profile_unchanged": True,
        }


def test_sparse_days_other_periods_and_today_do_not_count():
    s = State(scope=SCOPE)
    mix = point("catalog", 14)
    for day in range(6):
        for i in range(5):
            s.score(mix, day * DAY + i, continuous=i > 0)
        for i in range(2 if day < 3 else 3):
            s.score(mix, day * DAY + EVENING + i, continuous=i > 0)
            assert s.rhythm() is None
    now = 6 * DAY + EVENING
    for i in range(100):
        s.score(point("catalog", 12), now + i, continuous=i > 0)
        assert s.rhythm() == dict(hour=18, days=3, similar=3)
    assert "3 из 3 дней" in dashboard(Monitor(s, now + 122).snapshot(now + 123))
    s.score(point("catalog", 11), now + 145, continuous=True)
    assert s.rhythm()["similar"] == 0
    before = s.periods[-1].groups
    for metric in ("failed", "edge", "rejected"):
        error = point("catalog", 14)
        error.values[metric] = 1
        s.score(error, now + 150, continuous=True)
        assert s.rhythm() is None and s.periods[-1].groups == before
    s.score(mix, now + 15 * DAY, continuous=False)
    assert s.rhythm() is None and len(s.periods) == 1
    s.score(mix, now, continuous=False)
    assert len(s.periods) == 1 and s.periods[0].groups == 1


def test_calendar_is_bounded_and_checkpoint_is_compatible():
    s = State(scope=SCOPE)
    mix = point("catalog", 12)
    for i in range(30 * PER_DAY):
        s.score(mix, i * SECONDS, continuous=False)
    assert len(s.periods) == DAYS * PER_DAY + 1
    assert len(s.model_dump_json()) < LIMIT
    assert State.model_validate_json(s.model_dump_json()) == s
    legacy = s.model_dump(exclude={"periods"})
    old = State.model_validate(legacy)
    assert old.active == s.active and not old.periods
    for fault in ("count", "duplicate", "future", "expired"):
        data = s.model_dump()
        if fault == "count":
            data["periods"][-1]["mix"][0] += 1
        if fault == "duplicate":
            data["periods"][0] = data["periods"][1]
        if fault == "future":
            data["periods"][-1]["slot"] += 1
        if fault == "expired":
            data["periods"][0]["slot"] -= 1
        with pytest.raises(ValueError):
            State.model_validate(data)
