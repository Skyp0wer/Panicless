"""Paired histories with one more session check per 20 actions in expectation."""

import json
from random import Random

from .calibration import (
    ACTIONS,
    MIXES,
    REPEATS,
    SCOPE,
    STABLE,
    Dev2,
    Previous,
    State,
    draw,
    first_alert,
    shifted,
)

SEEDS = range(3000, 3060)
HORIZONS = (12, 40, 80)


def compare(seeds=SEEDS, *, stable=STABLE, repeats=REPEATS):
    totals = {
        name: {
            "stationary_alerts": 0,
            "unchanged": 0,
            "detected": dict.fromkeys(HORIZONS, 0),
            "direct": dict.fromkeys(HORIZONS, 0),
        }
        for name in ("previous", "dev2", "current")
    }
    # Count the discordant continuations as pairs. Ten continuations from
    # one initial state share that state, so report distinct seeds as well.
    pairs = {
        key: dict(both=0, dev2_only=0, current_only=0, neither=0) for key in ("unchanged", "direct")
    }
    improved, worse = set(), set()
    for seed in seeds:
        rng = Random(seed)
        weights = MIXES[seed % len(MIXES)]
        shifted_mix = shifted(weights, weights[ACTIONS.index("session")] + 5)
        states = {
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
        for _ in range(repeats):
            control = [draw(rng, weights) for _ in range(max(HORIZONS))]
            changed = [draw(rng, shifted_mix) for _ in range(max(HORIZONS))]
            hits = {}
            for key, s in states.items():
                counter = totals[key]
                noise = first_alert(s, control) is not None
                hit = first_alert(s, changed)
                hits[key] = dict(unchanged=noise, direct=bool(hit and hit[1]))
                counter["unchanged"] += int(noise)
                if hit:
                    for horizon in HORIZONS:
                        if hit[0] <= horizon:
                            counter["detected"][horizon] += 1
                            counter["direct"][horizon] += int(hit[1])
            for metric, counts in pairs.items():
                prior, current = hits["dev2"][metric], hits["current"][metric]
                key = ("neither", "current_only", "dev2_only", "both")[2 * prior + current]
                counts[key] += 1
                if metric == "unchanged" and prior != current:
                    (improved if prior else worse).add(seed)
    return {
        "paired": pairs,
        "changed_control_seeds": {
            "fewer_only": len(improved - worse),
            "more_only": len(worse - improved),
            "mixed": len(improved & worse),
        },
        "stable_groups": stable * len(seeds),
        "trials_per_arm": repeats * len(seeds),
        "session_increase_pp": 5,
        "horizon_groups": max(HORIZONS),
        **totals,
    }


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2))
