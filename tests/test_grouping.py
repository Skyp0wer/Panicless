"""The isolated ordering study must vary order alone, without changing outcomes or volume."""

from collections import Counter

import pytest

from bench.grouping import CONDITIONS, WIDTHS, blocks, compare, pieces
from panicless.stream.signals import ACTIONS, SIZE


@pytest.mark.parametrize("reads", [("catalog",), ("home", "catalog", "session")])
def test_navigation_reordering_preserves_all_actions_and_timing(reads):
    pairs = list(blocks(987, reads, 3))
    assert pairs == list(blocks(987, reads, 3))
    assert len(pairs) == 3
    for block in pairs:
        assert tuple(block) == WIDTHS
        control = block[1]
        assert len(control) == 10
        assert block[4] != control
        for items in block.values():
            assert len(items) == 10
            for key in ACTIONS:
                assert sum(p.values[key] for p in items) == sum(p.values[key] for p in control)
            for a, b in zip(items, control, strict=True):
                assert a.values["pace"] == b.values["pace"]
                assert a.values["latency"] == b.values["latency"]
                assert not any(a.values[k] for k in ("edge", "failed", "rejected"))
                assert sum(a.values[k] for k in ACTIONS) == SIZE


@pytest.mark.parametrize("width", WIDTHS)
def test_only_read_groups_are_bundled_and_remainders_survive(width):
    counts = Counter(catalog=7, home=3, session=1, orders=5)
    chunks = pieces(counts, ("catalog",), width)
    assert Counter(chunk[0] for chunk in chunks if len(chunk) == 1)["orders"] == 5
    assert all(len(chunk) == 1 or set(chunk) == {"catalog"} for chunk in chunks)
    assert max(map(len, chunks)) == width
    assert Counter(item for chunk in chunks for item in chunk) == counts


def test_ordering_study_counts_each_independent_history_once():
    for first, reads in CONDITIONS.values():
        result = compare(range(first, first + 6), reads, batches=5)
        assert result["histories"] == 6 and result["groups_per_history"] == 50
        assert result["actions_per_history"] == 1000
        assert list(result["modes"]) == list(WIDTHS)
        for record in result["modes"].values():
            assert 0 <= record["histories_with_alerts"] <= min(6, record["alerts"])
            assert record["learned"] + record["excluded"] == 300
            assert record["open_groups"] >= record["alerts"]
            assert record["profiles"] <= 6
