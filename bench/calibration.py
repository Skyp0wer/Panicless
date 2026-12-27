"""Reproducible, offline comparison of confirmation rules on paired histories."""

import json
from collections import Counter
from random import Random

from pydantic import Field

from panicless.stream.model import SCOPE, SIZE, Change, Point, State
from panicless.stream.signals import ACTIONS
from panicless.stream.trend import LAG, MIN_BASE, PREVIOUS_MAX, WIDE_MIN, Trend, compare_window

# Percentages in ACTIONS order. Three different anonymous mixes, no shop connection.
MIXES = (
    (15, 43, 17, 5, 5, 7, 5, 3, 0),
    (12, 20, 20, 10, 11, 12, 10, 5, 0),
    (20, 65, 8, 2, 1, 2, 1, 1, 0),
)
SEEDS = range(1000, 1060)
TARGETS = (30, 50, 70)
STABLE = 1000
REPEATS = 10
HORIZON = 12


class Previous(State):
    """The dev1 adaptive/initial detector without the long-window comparison."""

    def sustained(self, point, *, continuous):
        return {}

    @staticmethod
    def confirmed(changes: list[Change]) -> bool:
        return any(
            c.consecutive
            >= (
                3
                if c.metric in ACTIONS and 0 < c.expected < SIZE / 10 and c.observed < SIZE / 3
                else 2
            )
            for c in changes
        )


class Dev2Trend(Trend):
    """Fixed reference window and evidence rules from the previous release."""

    def compare(self, rows):
        if len(self.base) < MIN_BASE:
            return {}
        result = compare_window(self.base[-PREVIOUS_MAX:], rows)
        if len(self.trail) == LAG and len(self.base) >= WIDE_MIN + LAG:
            wide = compare_window(self.base[:-LAG], self.trail + rows)
            return wide | result
        return result


class Dev2(State):
    """Keep the former fast decision independent of the current Change.required."""

    trend: Dev2Trend = Field(default_factory=Dev2Trend)

    @staticmethod
    def confirmed(changes: list[Change]) -> bool:
        for c in changes:
            if c.support:
                return True
            rare = c.metric in ACTIONS and 0 < c.expected < SIZE / 10 and c.observed < SIZE / 3
            marginal = (
                c.metric in ACTIONS
                and c.against == "adaptive"
                and c.expected >= SIZE / 10
                and c.expected < c.observed < SIZE / 2
                and c.observed - c.limit < 1
            )
            if c.consecutive >= (3 if rare or marginal else 2):
                return True
        return False


class TwoGroups(Previous):
    """Previous decision rule, used solely for the paired comparison."""

    @staticmethod
    def confirmed(changes: list[Change]) -> bool:
        return any(c.consecutive >= 2 for c in changes)


def draw(rng, weights):
    counts = Counter(rng.choices(ACTIONS, weights=weights, k=SIZE))
    values = {key: counts[key] for key in ACTIONS}
    values.update(rejected=0, edge=0, failed=0, pace=rng.uniform(1, 2), latency=rng.uniform(5, 15))
    return Point(values=values)


def shifted(weights, target):
    index = ACTIONS.index("session")
    result = [value * (100 - target) / (100 - weights[index]) for value in weights]
    result[index] = target
    return result


def first_alert(state, rows) -> tuple[int, bool] | None:
    """Count a direct hit only if the injected change alone confirmed the first alert."""
    probe = state.model_copy(deep=True)
    for i, point in enumerate(rows, 1):
        row = probe.score(point, state.groups + i, continuous=True)
        if probe.alerts > state.alerts:
            return i, any(
                c.direction == ("session", True) and probe.confirmed([c]) for c in row.changes
            )
    return None


def compare(seeds=SEEDS, *, stable=STABLE, repeats=REPEATS):
    totals = {
        k: {
            "stationary_alerts": 0,
            "detected": dict.fromkeys(TARGETS, 0),
            "direct": dict.fromkeys(TARGETS, 0),
        }
        for k in ("pair", "previous", "dev2", "current")
    }
    for seed in seeds:
        rng = Random(seed)
        weights = MIXES[seed % len(MIXES)]
        states = {
            "pair": TwoGroups(scope=SCOPE),
            "previous": Previous(scope=SCOPE),
            "dev2": Dev2(scope=SCOPE),
            "current": State(scope=SCOPE),
        }
        for index in range(stable):
            point = draw(rng, weights)
            for s in states.values():
                s.score(point, index + 1, continuous=True)
        for key, s in states.items():
            totals[key]["stationary_alerts"] += s.alerts
        for target in TARGETS:
            new_weights = shifted(weights, target)
            for _ in range(repeats):
                # Draw each sequence once, before either rule can stop early.
                rows = [draw(rng, new_weights) for _ in range(HORIZON)]
                for key, state in states.items():
                    if hit := first_alert(state, rows):
                        totals[key]["detected"][target] += 1
                        totals[key]["direct"][target] += int(hit[1])
    return {
        "stable_groups": stable * len(seeds),
        "trials_per_target": repeats * len(seeds),
        "horizon_groups": HORIZON,
        **totals,
    }


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2))
