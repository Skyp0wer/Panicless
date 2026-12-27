"""Opt-in catalogue diagnostics for an isolated shop. No request or visitor fields."""

from contextlib import closing
from http.client import HTTPConnection

from pydantic import Field, model_validator

from panicless.inputs import unique_json
from panicless.models import Record
from panicless.stream.checkpoint import LIMIT
from panicless.stream.model import SCOPE, Phase, Window
from panicless.stream.monitor import Snapshot
from panicless.stream.signals import METRICS, Metric

GROUPS = 510


class Group(Record):
    index: int = Field(ge=1, le=GROUPS)
    phase: Phase
    metrics: list[Metric] = Field(max_length=len(METRICS))

    @model_validator(mode="after")
    def consistent(self):
        if self.metrics != sorted(set(self.metrics)) or bool(self.metrics) != (
            self.phase in ("watch", "alert")
        ):
            raise ValueError("Invalid group indicators")
        return self

    @classmethod
    def from_window(cls, item: Window):
        return cls(
            index=item.index, phase=item.phase, metrics=sorted(c.metric for c in item.changes)
        )


class Trace:
    def __init__(self):
        self.rows: dict[int, Group] = {}

    def observe(self, sample: Snapshot):
        state = sample.state
        if state.scope != SCOPE or state.groups > GROUPS:
            raise ValueError("Unexpected diagnostic profile")
        for window in state.history:
            row = Group.from_window(window)
            prior = self.rows.get(row.index)
            # Later warmup candidates can disqualify an earlier training group.
            if prior and prior != row and (prior.phase, row.phase) != ("learning", "outlier"):
                raise ValueError("Inconsistent overlapping samples")
            self.rows[row.index] = row

    def poll(self):
        with closing(HTTPConnection("127.0.0.1", 8090, timeout=2)) as client:
            client.request("GET", "/snapshot.json")
            with client.getresponse() as response:
                data = response.read(LIMIT + 1)
                if (
                    response.status != 200
                    or response.getheader("Cache-Control") != "no-store"
                    or len(data) > LIMIT
                ):
                    raise ValueError("Unexpected observer response")
        self.observe(Snapshot.model_validate(unique_json(data)))

    def dump(self):
        return [self.rows[i].model_dump() for i in sorted(self.rows)]


def summarize(rows, final: Snapshot):
    """Fill the in-flight tail from the final reading. Never infer unseen groups."""
    if not isinstance(rows, list) or len(rows) > GROUPS:
        raise ValueError("Invalid diagnostic trace")
    trace = Trace()
    last = 0
    for raw in rows:
        row = Group.model_validate(raw)
        if not last < row.index <= final.state.groups:
            raise ValueError("Unexpected group order")
        trace.rows[row.index] = row
        last = row.index
    trace.observe(final)
    excluded = [row for row in trace.dump() if row["phase"] not in ("learning", "ready", "normal")]
    seen = len(trace.rows)
    return dict(
        complete=seen == GROUPS and len(excluded) == final.state.excluded,
        seen=seen,
        expected=GROUPS,
        excluded=excluded,
    )


if __name__ == "__main__":
    # Only the disposable measuring container calls this entry point.
    from bench.pairs import main

    raise SystemExit(main(trace=Trace()))
