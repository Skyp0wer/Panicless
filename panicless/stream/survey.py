"""Anonymous per-operation totals. Never accept names, addresses or session IDs on the wire."""

import re
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from ..models import Record
from .signals import Cooldown, Count, Event, GuardPulse, Timestamp

Mode = Literal["observe", "learn", "protect", "strict"]
MODES = {"o": "observe", "l": "learn", "p": "protect", "s": "strict"}
SAMPLE = re.compile(rb"([olps])\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,2})\.([uadxb])\.([0-3])")
Index = Annotated[str, Field(pattern=r"^(?:[1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$")]
RoleIndex = Annotated[str, Field(pattern=r"^(?:[1-9]|1[0-6])$")]


class Estimate(Record):
    stopped: Count = 0
    unsafe: Count = 0
    last: Timestamp = 0

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.unsafe > self.stopped or (not self.stopped and self.last):
            raise ValueError("Invalid shadow totals")
        return self


class Observed(Record):
    total: Count = 0
    allowed: Count = 0
    denied: Count = 0
    mismatched: Count = 0
    paused: Count = 0
    fresh_allow: bool = False
    roles: dict[RoleIndex, Count] = Field(default_factory=dict, max_length=16)
    protect: Estimate = Field(default_factory=Estimate)
    strict: Estimate = Field(default_factory=Estimate)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        verified = self.allowed + self.denied + self.mismatched
        if (
            (self.fresh_allow and not self.allowed)
            or verified != sum(self.roles.values())
            or verified + self.paused > self.total
            or any(
                t.stopped > self.total - self.paused or t.stopped - t.unsafe > self.denied
                for t in (self.protect, self.strict)
            )
        ):
            raise ValueError("Inconsistent role evidence")
        return self


class Survey(Record):
    actions: dict[Index, Observed] = Field(default_factory=dict, max_length=128)
    hours: list[Count] = Field(default_factory=lambda: [0] * 24, min_length=24, max_length=24)
    unbound: Count = 0
    recovering: Count = Field(default=0, le=20)

    def interrupt(self):
        # Keep recorded risks and lifetime totals. A prior approval sample cannot bridge a gap.
        self.recovering = 20
        for op in self.actions.values():
            op.fresh_allow = False
            op.protect.last = op.strict.last = 0

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if sum(self.hours) != self.unbound + sum(x.total for x in self.actions.values()):
            raise ValueError("Unaccounted observation")
        return self

    def add(self, sample, when: int):
        if self.recovering:
            self.recovering -= 1
        self.hours[(when // 3600) % 24] += 1
        key, role, outcome, mask = sample
        if key == 0:
            self.unbound += 1
            return
        stats = self.actions.setdefault(str(key), Observed())
        stats.total += 1
        if role:
            k = str(role)
            stats.roles[k] = stats.roles.get(k, 0) + 1
        stats.allowed += int(outcome == "a")
        stats.fresh_allow |= outcome == "a"
        stats.denied += int(outcome == "d")
        stats.mismatched += int(outcome == "x")
        stats.paused += int(outcome == "b")
        for bit, estimate in ((1, stats.protect), (2, stats.strict)):
            if mask & bit:
                estimate.stopped += 1
                estimate.unsafe += int(outcome != "d")
                estimate.last = when


def decode(data: bytes, event: Event):
    m = SAMPLE.fullmatch(data)
    if not m:
        raise ValueError("Missing signal metadata")
    code, limit, key, role, outcome, mask = (s.decode("ascii") for s in m.groups())
    mode = MODES[code]
    limit, key, role, mask = map(int, (limit, key, role, mask))
    if (
        limit > 128
        or key > 128
        or role > 16
        or (limit and mode in ("observe", "learn"))
        or (not key and (role or mask or outcome != "u"))
        or bool(role) != (outcome in ("a", "d", "x"))
        or (role and not event.upstream)
        or (outcome == "d" and event.status not in (401, 403))
        or (outcome == "a" and not 200 <= event.status < 300)
        or (outcome == "b" and (not isinstance(event, Cooldown) or mask))
        or (mask and (not event.upstream or mode == "observe"))
        or (isinstance(event, GuardPulse) and key)
    ):
        raise ValueError("Invalid signal metadata")
    return mode, limit, (key, role, outcome, mask)
