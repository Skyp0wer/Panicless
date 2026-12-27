"""Compare disjoint histories of anonymous action counts. No visitor can be identified."""

from math import sqrt
from typing import Annotated, Self

from pydantic import Field, model_validator

from ..models import Record
from .signals import ACTIONS, SIZE, Action

SPAN = 12
MIN_BASE = 24
PREVIOUS_MAX = 96
SHORT_MAX = 192
WIDE = 80
WIDE_MIN = 96
WIDE_MAX = 192
LAG = WIDE - SPAN
MAX_BASE = LAG + WIDE_MAX
Bin = Annotated[int, Field(ge=0, le=SIZE)]
Mix = Annotated[list[Bin], Field(min_length=len(ACTIONS), max_length=len(ACTIONS))]


class Evidence(Record):
    """Sufficient statistics of the older reference and the two recent halves."""

    groups: int = Field(ge=MIN_BASE, le=WIDE_MAX)
    total: int = Field(ge=0, le=WIDE_MAX * SIZE)
    squares: int = Field(ge=0, le=WIDE_MAX * SIZE**2)
    recent: list[Bin] = Field(min_length=SPAN, max_length=WIDE)
    # Older checkpoints must still validate against the original boundary.
    refined: bool = False

    @property
    def expected(self) -> float:
        return self.total / self.groups

    @property
    def average(self) -> float:
        return sum(self.recent) / len(self.recent)

    @property
    def limit(self) -> float:
        margin = tolerance(self.groups, self.total, self.squares, self.recent, refined=self.refined)
        return self.expected + (margin if self.average > self.expected else -margin)

    @model_validator(mode="after")
    def check(self) -> Self:
        if (
            not (
                (
                    len(self.recent) == SPAN
                    and self.groups <= (SHORT_MAX if self.refined else PREVIOUS_MAX)
                )
                or (len(self.recent) == WIDE and self.groups >= WIDE_MIN and not self.refined)
            )
            or self.squares * self.groups < self.total**2
            or self.squares > SIZE * self.total
            or not sustained(
                self.groups, self.total, self.squares, self.recent, refined=self.refined
            )
        ):
            raise ValueError("Invalid sustained shift evidence")
        return self


def tolerance(
    n: int, total: int, squares: int, recent: list[int], *, refined: bool = False
) -> float:
    # Engineering guardrails, not a significance test. Include uncertainty in BOTH
    # samples and increase the noise floor for naturally clustered shop journeys.
    expected = total / n
    empirical = (squares - total**2 / n) / (n - 1)
    # A regular workflow can be much less variable than independent draws.
    # Only use a lower floor when every recent group moved the same way
    # and even the closest one is outside the old two-sigma band.
    if len(recent) == SPAN and empirical <= 0.25:
        clearance = max(0.5, 2 * sqrt(empirical))
        if min(recent) >= expected + clearance or max(recent) <= expected - clearance:
            return 1.0
    size = len(recent)
    pooled = (total + sum(recent)) / (n + size)
    variance = max(pooled * (1 - pooled / SIZE), empirical)
    error = sqrt(variance * (1 / n + 1 / size))
    if size == WIDE:
        return max(0.75, 4.7 * error)
    # For an infrequent action a few extra occurrences can cross a symmetric
    # band. In the noisy short sample reserve three counts across 12 groups.
    # Treat a drop in a near-universal action as an increase in its complement.
    margin = max(1.5, 4.5 * error)
    if refined and (
        (expected < 3 and sum(recent) > size * expected)
        or (expected > SIZE - 3 and sum(recent) < size * expected)
    ):
        margin += 3 / SPAN
    return margin


def sustained(
    n: int, total: int, squares: int, recent: list[int], *, refined: bool = False
) -> bool:
    expected = total / n
    size = len(recent)
    half = size // 2
    delta = sum(recent) / size - expected
    margin = tolerance(n, total, squares, recent, refined=refined)
    sign = 1 if delta > 0 else -1
    # A single group need not be representative at the longer horizon.
    tail = (
        (sum(recent[-SPAN:]) / SPAN - expected) * sign >= margin / 2
        if size == WIDE
        else (recent[-1] - expected) * sign >= 0.5
    )
    return (
        abs(delta) >= margin
        and tail
        and (sum(recent[:half]) / half - expected) * sign >= margin / 2
        and (sum(recent[half:]) / half - expected) * sign >= margin / 2
    )


def compare_window(
    base: list[Mix], rows: list[Mix], *, refined: bool = False
) -> dict[Action, Evidence]:
    result = {}
    n = len(base)
    floor = 1 if len(rows) == SPAN else 0.75
    for key, past, current in zip(
        ACTIONS, zip(*base, strict=True), zip(*rows, strict=True), strict=True
    ):
        total = sum(past)
        if abs(sum(current) / len(rows) - total / n) < floor:
            continue
        squares = sum(v * v for v in past)
        recent = list(current)
        if sustained(n, total, squares, recent, refined=refined):
            result[key] = Evidence(
                groups=n, total=total, squares=squares, recent=recent, refined=refined
            )
    return result


class Trend(Record):
    # The latest SPAN groups live in State.history. The trail is the preceding
    # clean sequence, including watched groups. Only approved counts enter base.
    base: list[Mix] = Field(default_factory=list, max_length=MAX_BASE)
    trail: list[Mix] = Field(default_factory=list, max_length=LAG)
    streak: int = Field(default=0, ge=0, le=SPAN)

    @model_validator(mode="after")
    def check(self) -> Self:
        if (self.trail and self.streak != SPAN) or any(
            sum(row) != SIZE for row in (*self.base, *self.trail)
        ):
            raise ValueError("Invalid rolling action counts")
        return self

    def interrupt(self) -> None:
        self.streak = 0
        self.trail = []

    def advance(self, mix: Mix, *, approved: bool) -> None:
        self.trail = [*self.trail, mix][-LAG:]
        if approved:
            self.base = [*self.base, mix][-MAX_BASE:]

    def compare(self, rows: list[Mix]) -> dict[Action, Evidence]:
        if len(self.base) < MIN_BASE:
            return {}
        result = compare_window(self.base[-SHORT_MAX:], rows, refined=True)
        # At most one base entry is admitted per group. Skipping the most
        # recent LAG entries therefore keeps the two samples disjoint even
        # when several watched groups never entered the reference.
        if len(self.trail) == LAG and len(self.base) >= WIDE_MIN + LAG:
            wide = compare_window(self.base[:-LAG], self.trail + rows)
            return wide | result
        return result
