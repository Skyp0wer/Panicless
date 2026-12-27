"""Causal daily replay. Hold out the next day and compare two independent continuations."""

import json

from panicless.stream.model import SIZE, Decision, State, measure, scope_for
from panicless.stream.signals import Event

DAY = 86400
EVENING = 18 * 3600


def point(name: str, count: int):
    def event(action):
        return Event(action=action, status=200, upstream=True, elapsed_ms=8)

    return measure([event(name)] * count + [event("session")] * (SIZE - count), 19)


def replay(ingress="web"):
    regular = point("catalog", 14)
    peak = point("catalog", 1)
    different = point("home", 14)
    model = State(scope=scope_for(ingress))
    for day in range(30):
        for i in range(5):
            model.score(regular, day * DAY + 9 * 3600 + i * 20, continuous=i > 0)
        at = day * DAY + EVENING
        for i in range(3):
            model.score(peak, at + i * 20, continuous=i > 0)
        if not day:
            model.review(Decision(scope=model.scope, index=model.groups, reason="sale"), at + 40)
        for i in range(3):
            model.score(regular, day * DAY + 22 * 3600 + i * 20, continuous=i > 0)

    results = {}
    for kind, value in (("recurring", peak), ("different", different)):
        # Same history for the two branches. No example from the holdout day
        # can become its own supporting evidence.
        trial = State.model_validate_json(model.model_dump_json())
        begin = trial.alerts
        at = 30 * DAY + EVENING
        for i in range(3):
            row = trial.score(value, at + i * 20, continuous=i > 0)
        results[kind] = {
            "period": trial.rhythm(),
            "old_label": bool(trial.neighbor(row, row.at)),
            "new_alerts": trial.alerts - begin,
            "profile_unchanged": trial.active == model.active,
        }
    return {"ingress": ingress, "days": 30, "history_groups": model.groups, **results}


if __name__ == "__main__":
    print(json.dumps([replay("web"), replay("onion")], indent=2))
