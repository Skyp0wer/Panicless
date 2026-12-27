"""Offline ordering study. Match counts per 200 actions, score groups of 20.

Within a block each variant preserves timing features and all action counts.
Navigation chunks are shuffled, not capped runs: adjacent chunks can coincide.
All observations are successful. This measures alerts, never customer blocks.
"""

import json
from collections import Counter
from random import Random

from panicless.stream.model import SCOPE, Point, State
from panicless.stream.signals import ACTIONS, SIZE

from .calibration import MIXES

WIDTHS = (1, 2, 4)
CONDITIONS = {
    "navigation": (14001, ("home", "catalog", "session")),
    "catalog": (15000, ("catalog",)),
}
GROUPS = 10


def pieces(counts, reads, width):
    chunks = []
    for key in ACTIONS:
        size = width if key in reads else 1
        whole, tail = divmod(counts[key], size)
        chunks.extend([(key,) * size] * whole)
        if tail:
            chunks.append((key,) * tail)
    return chunks


def blocks(seed, reads, batches):
    rng = Random(seed)
    shuffles = {w: Random(31 * seed + w) for w in WIDTHS}
    weights = MIXES[seed % len(MIXES)]
    for _ in range(batches):
        counts = Counter(rng.choices(ACTIONS, weights=weights, k=GROUPS * SIZE))
        timing = [
            dict(rejected=0, edge=0, failed=0, pace=rng.uniform(1, 2), latency=rng.uniform(5, 15))
            for _ in range(GROUPS)
        ]
        block = {}
        for width, shuffle in shuffles.items():
            chunks = pieces(counts, reads, width)
            shuffle.shuffle(chunks)
            sequence = [item for chunk in chunks for item in chunk]
            if Counter(sequence) != counts:
                raise ValueError("Reordering changed the action mix")
            block[width] = []
            for index, features in enumerate(timing):
                start = index * SIZE
                values = Counter(sequence[start : start + SIZE])
                point = Point(values=features | {k: values[k] for k in ACTIONS})
                block[width].append(point)
        yield block


def compare(seeds, reads, *, batches=100):
    total = {
        w: dict(alerts=0, histories_with_alerts=0, open_groups=0, learned=0, excluded=0, profiles=0)
        for w in WIDTHS
    }
    for seed in seeds:
        states = {w: State(scope=SCOPE) for w in WIDTHS}
        for block in blocks(seed, reads, batches):
            for width, state in states.items():
                for point in block[width]:
                    state.score(point, 20 * (state.groups + 1), continuous=True)
                    total[width]["open_groups"] += int(state.open_alert)
        for width, state in states.items():
            row = total[width]
            row["alerts"] += state.alerts
            row["histories_with_alerts"] += int(state.alerts > 0)
            row["learned"] += state.learned
            row["excluded"] += state.excluded
            row["profiles"] += int(state.active is not None)
    return dict(
        histories=len(seeds),
        groups_per_history=batches * GROUPS,
        actions_per_history=batches * GROUPS * SIZE,
        modes=total,
    )


if __name__ == "__main__":
    print(
        json.dumps(
            {
                label: dict(
                    first_seed=first, reads=reads, **compare(range(first, first + 120), reads)
                )
                for label, (first, reads) in CONDITIONS.items()
            },
            indent=2,
        )
    )
