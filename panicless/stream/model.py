"""Small online reference for MyShop. One pass, bounded memory, no action channel."""

from collections import Counter
from math import ceil, sqrt
from statistics import median
from typing import Annotated, Literal, Self, get_args

from pydantic import Field, model_validator

from ..models import Record
from .signals import ACTIONS, METRICS, SIZE, Action, Count, Event, Metric, Pauses, Timestamp
from .survey import Survey
from .trend import SPAN, Evidence, Trend

WARMUP = 5
HISTORY = 16
ALPHA = 0.1
FixedScope = Literal[
    "myshop.local.web.C.shop-control-v1.stream-v1",
    "myshop.local.onion.C.shop-control-v1.stream-v1",
]
SCOPE, ONION_SCOPE = get_args(FixedScope)
Scope = FixedScope | Annotated[str, Field(pattern=r"^(app|edge)\.(web|onion)\.[0-9a-f]{64}$")]


def scope_for(ingress: str) -> Scope:
    if ingress == "web":
        return SCOPE
    if ingress == "onion":
        return ONION_SCOPE
    raise ValueError("Unknown observation profile")


Number = Annotated[float, Field(ge=0, le=1e16, allow_inf_nan=False)]
Phase = Literal[
    "learning",
    "ready",
    "normal",
    "watch",
    "alert",
    "recovering",
    "recovered",
    "excluded",
    "outlier",
]


Hold = Literal["failed", "edge", "rejected"]


def hold_reason(failed: float, edge: float, rejected: float) -> Hold | None:
    if failed:
        return "failed"
    if edge:
        return "edge"
    if rejected >= 5:
        return "rejected"
    return None


class Point(Record):
    values: dict[Metric, Number]

    @model_validator(mode="after")
    def check_values(self) -> Self:
        if set(self.values) != set(METRICS):
            raise ValueError("Incomplete feature vector")
        if (
            abs(sum(self.values[k] for k in ACTIONS) - SIZE) > 1e-6
            or sum(self.values[k] for k in ("rejected", "edge", "failed")) > SIZE + 1e-6
            or self.values["pace"] > 1000
            or self.values["latency"] > 86_400_000
        ):
            raise ValueError("Invalid feature vector")
        return self


def measure(batch: list[Event], duration: float) -> Point:
    """Counts use equal denominators. Pace excludes the gap before the first event."""
    if len(batch) != SIZE or duration < 0:
        raise ValueError("Need one complete group")
    counts = Counter(item.action for item in batch)
    outcomes = Counter(item.outcome for item in batch)
    values = {key: counts[key] for key in ACTIONS}
    values.update(
        rejected=outcomes["rejected"],
        edge=outcomes["edge"],
        failed=outcomes["failed"],
        pace=(SIZE - 1) / max(0.02, duration),
        latency=sorted(e.elapsed_ms for e in batch)[ceil(0.9 * SIZE) - 1],
    )
    return Point(values=values)


class Reference(Record):
    groups: Count = Field(ge=1)
    first_at: Timestamp
    updated_at: Timestamp
    mean: Point
    variance: dict[Metric, Number]

    @model_validator(mode="after")
    def check_shape(self) -> Self:
        if set(self.variance) != set(METRICS) or any(
            v > (86_400_000 if k == "latency" else 1000 if k == "pace" else SIZE) ** 2
            for k, v in self.variance.items()
        ):
            raise ValueError("Invalid variance")
        return self

    def learn(self, point: Point, now: int) -> "Reference":
        # Equal weights until the initial reference is complete, then EW mean and
        # EW population variance. Construct a new value so the anchor stays frozen.
        weight = 1 / (self.groups + 1) if self.groups < WARMUP else ALPHA
        mean, variance = {}, {}
        for key, old in self.mean.values.items():
            delta = point.values[key] - old
            mean[key] = old + weight * delta
            variance[key] = (1 - weight) * (self.variance[key] + weight * delta * delta)
        return Reference(
            groups=self.groups + 1,
            first_at=self.first_at,
            updated_at=now,
            mean=Point(values=mean),
            variance=variance,
        )


class Change(Record):
    metric: Metric
    observed: Number
    expected: Number
    limit: Number
    against: Literal["initial", "adaptive", "sustained"]
    support: Evidence | None = None
    consecutive: int = Field(default=1, ge=1, le=3)

    @model_validator(mode="after")
    def check_support(self) -> Self:
        if (self.against == "sustained") != (self.support is not None):
            raise ValueError("Missing or unexpected trend evidence")
        if self.support and (
            self.metric not in ACTIONS
            or self.observed != self.support.recent[-1]
            or self.expected != self.support.expected
            or self.limit != self.support.limit
            or self.consecutive != 1
        ):
            raise ValueError("Trend evidence does not match the group")
        return self

    @property
    def required(self) -> int:
        if self.support:
            # The two consecutive halves have already confirmed each other.
            return 1
        # Occasional reads can cluster in small samples. Only wait longer for
        # previously seen, infrequent actions below a third of the new group.
        if self.metric in ACTIONS and 0 < self.expected < SIZE / 10 and self.observed < SIZE / 3:
            return 3
        # Borderline crossings occur in both directions. Require a third
        # group near either reference without delaying clear jumps, service
        # faults, pace, latency or a first appearance from a zero baseline.
        if (
            self.metric in ACTIONS
            and 0 < self.expected < SIZE
            and abs(self.observed - self.limit) < 2.5
            and (self.observed < self.expected or self.observed < SIZE / 2)
        ):
            return 3
        return 2

    @property
    def direction(self) -> tuple[str, bool]:
        value = self.support.average if self.support else self.observed
        return self.metric, value > self.expected


def band(key: str, expected: float, spread: float) -> float:
    if key == "pace":
        return max(3, expected * 2, 3 * spread)
    if key == "latency":
        return max(50, expected * 2, 3 * spread)
    # Binomial noise floor for equal-size groups, including the extremes.
    noise = sqrt(max(0, expected * (1 - expected / SIZE)))
    return max(3, 3 * noise, 3 * spread)


def deviations(point: Point, ref: Reference, *, initial: bool) -> list[Change]:
    """Noise floors are engineering tolerances for this lab, not confidence levels."""
    result = []
    for key, expected in ref.mean.values.items():
        value = point.values[key]
        spread = sqrt(ref.variance[key])
        tolerance = band(key, expected, spread)
        if initial:
            tolerance *= 1.5
        high = value > expected + tolerance
        # A reduction in errors, pace or latency is not an alarm.
        if high or (key in ACTIONS and value < expected - tolerance):
            result.append(
                Change(
                    metric=key,
                    observed=value,
                    expected=expected,
                    limit=expected + tolerance if high else expected - tolerance,
                    against="initial" if initial else "adaptive",
                )
            )
    return result


class Window(Record):
    index: Count = Field(ge=1)
    at: Timestamp
    values: Point
    phase: Phase
    changes: list[Change] = Field(max_length=len(METRICS))
    learned: bool

    @model_validator(mode="after")
    def check_evidence(self) -> Self:
        if (
            self.learned != (self.phase in ("learning", "ready", "normal"))
            or bool(self.changes) != (self.phase in ("watch", "alert"))
            or len({c.metric for c in self.changes}) != len(self.changes)
            or any(c.observed != self.values.values[c.metric] for c in self.changes)
            or any(
                not v.is_integer()
                for k, v in self.values.values.items()
                if k not in ("pace", "latency")
            )
        ):
            raise ValueError("Invalid group evidence")
        return self


def atypical(rows: list[Window]) -> set[int]:
    """Screen the first five candidates together, so even the first can be held out."""
    excluded = set()
    for key in METRICS:
        values = [row.values.values[key] for row in rows]
        center = median(values)
        mad = median(abs(v - center) for v in values)
        tolerance = band(key, center, 1.4826 * mad)
        for row, value in zip(rows, values, strict=True):
            if abs(value - center) > tolerance:
                excluded.add(row.index)
    return excluded


def seed_reference(rows: list[Window]) -> Reference:
    ref = Reference(
        groups=1,
        first_at=rows[0].at,
        updated_at=rows[0].at,
        mean=rows[0].values,
        variance=dict.fromkeys(METRICS, 0.0),
    )
    for row in rows[1:]:
        ref = ref.learn(row.values, row.at)
    return ref


# Labels describe a past observation only. They are never used as access decisions.
Reason = Literal["sale", "release", "exercise", "incident", "unresolved"]
MAX_REVIEWS = 16
VALID_FOR = 30 * 24 * 60 * 60


class Decision(Record):
    scope: Scope
    index: Count = Field(ge=1)
    reason: Reason


class Review(Decision):
    at: Timestamp
    # Only small aggregate features. No order, session, visitor or URL.
    mix: dict[Action, Count]
    directions: dict[Metric, bool]

    @model_validator(mode="after")
    def check_review(self) -> Self:
        if set(self.mix) != set(ACTIONS) or sum(self.mix.values()) != SIZE or not self.directions:
            raise ValueError("Invalid reviewed group")
        return self

    @classmethod
    def from_window(cls, decision: Decision, row: Window, now: int) -> Self:
        if row.phase != "alert" or row.index != decision.index or now < row.at:
            raise ValueError("A confirmed observation is required")
        return cls(
            **decision.model_dump(),
            at=now,
            mix={a: int(row.values.values[a]) for a in ACTIONS},
            directions=dict(c.direction for c in row.changes),
        )

    def distance(self, row: Window) -> int | None:
        # Count how many of the 20 actions would have to be reassigned.
        # A change in the opposite direction or a new metric is not a match.
        if self.directions != dict(c.direction for c in row.changes):
            return None
        return sum(max(0, self.mix[a] - int(row.values.values[a])) for a in ACTIONS)


# Calendar evidence stays separate from the adaptive reference. It can describe
# a repeated peak but may never waive a detection, even after many repetitions.
DAYS = 14
PER_DAY = 12
SECONDS = 86400 // PER_DAY
MIN_PERIOD_GROUPS = 3
MIN_DAYS = 3


class Period(Record):
    slot: Count
    groups: Count = Field(ge=1)
    mix: list[Count] = Field(min_length=len(ACTIONS), max_length=len(ACTIONS))

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if sum(self.mix) != SIZE * self.groups:
            raise ValueError("Invalid calendar aggregate")
        return self

    def similar(self, mix: list[int]) -> bool:
        # The mean mix in that period can differ by at most two of 20 actions.
        distance = sum(abs(v * self.groups - n) for v, n in zip(mix, self.mix, strict=True))
        return distance <= 4 * self.groups


def daily_mix(row: Window) -> list[int] | None:
    values = row.values.values
    if any(values[key] for key in ("failed", "rejected", "edge")):
        return None
    return [int(values[k]) for k in ACTIONS]


class State(Pauses):
    scope: Scope
    survey: Survey | None = None
    trend: Trend = Field(default_factory=Trend)
    candidates: list[Window] = Field(default_factory=list, max_length=WARMUP - 1)
    active: Reference | None = None
    initial: Reference | None = None
    history: list[Window] = Field(default_factory=list, max_length=HISTORY)
    groups: Count = 0
    alerts: Count = 0
    open_alert: bool = False
    last_alert: Window | None = None
    excluded: Count = 0
    resets: Count = 0
    discarded: Count = 0
    gaps: Count = 0
    invalid: Count = 0
    reviews: list[Review] = Field(default_factory=list, max_length=MAX_REVIEWS)
    periods: list[Period] = Field(default_factory=list, max_length=DAYS * PER_DAY + 1)

    @model_validator(mode="after")
    def check_history(self) -> Self:
        if self.survey is not None and not self.scope.startswith("edge."):
            raise ValueError("Only edge profiles carry local route totals")
        if (
            self.trend.streak > len(self.history)
            or self.trend.streak + len(self.trend.trail) > self.groups
            or len(self.trend.base) > min(self.learned, max(0, self.groups - SPAN))
            or any(
                daily_mix(w) is None for w in self.history[len(self.history) - self.trend.streak :]
            )
        ):
            raise ValueError("Inconsistent rolling history")
        extra = min(len(self.trend.trail), len(self.history) - SPAN)
        if extra > 0 and self.trend.trail[-extra:] != [
            daily_mix(w) for w in self.history[-SPAN - extra : -SPAN]
        ]:
            raise ValueError("Trend disagrees with earlier groups")
        for i, row in enumerate(self.history):
            for change in row.changes:
                if not change.support:
                    continue
                count = min(i + 1, len(change.support.recent))
                rows = self.history[i + 1 - count : i + 1]
                if [w.values.values[change.metric] for w in rows] != change.support.recent[-count:]:
                    raise ValueError("Trend disagrees with group history")
        if self.periods:
            slots = [day.slot for day in self.periods]
            if (
                slots != sorted(set(slots))
                or sum(day.groups for day in self.periods) > self.groups
                or not self.last
                or slots[-1] > self.last.at // SECONDS
                or slots[0] < self.last.at // SECONDS - DAYS * PER_DAY
            ):
                raise ValueError("Invalid period chronology")
        recent = {w.index: w for w in self.history}
        alerts = [w for w in self.history if w.phase == "alert"]
        if self.last_alert:
            recent.setdefault(self.last_alert.index, self.last_alert)
        for review in self.reviews:
            if (
                review.scope != self.scope
                or not self.alerts
                or not self.last_alert
                or review.index > self.last_alert.index
                or (
                    review.index in recent
                    and Review.from_window(
                        Decision(scope=self.scope, index=review.index, reason=review.reason),
                        recent[review.index],
                        review.at,
                    )
                    != review
                )
            ):
                raise ValueError("Feedback is not bound to a local alert")
        if len({r.index for r in self.reviews}) != len(self.reviews):
            raise ValueError("Duplicate feedback")
        if (
            (alerts and self.last_alert != alerts[-1])
            or (
                self.last_alert
                and recent.get(self.last_alert.index, self.last_alert) != self.last_alert
            )
            or (self.last and self.last.phase in ("alert", "recovering") and not self.open_alert)
            or (
                self.open_alert
                and self.last
                and self.last.phase not in ("alert", "recovering", "excluded")
            )
            or any(recent.get(r.index, r) != r for r in self.candidates)
            or (
                not self.initial
                and any(
                    w.phase not in ("learning", "outlier", "excluded")
                    or (w.phase == "learning" and w not in self.candidates)
                    for w in self.history
                )
            )
        ):
            raise ValueError("Inconsistent traffic evidence")
        if (
            [w.index for w in self.history]
            != list(range(max(1, self.groups - HISTORY + 1), self.groups + 1))
            or self.paused_total > self.groups * SIZE + self.discarded
            or (self.scope.startswith("app.") and self.paused_total)
            or self.alerts > self.excluded
            or bool(self.alerts) != bool(self.last_alert)
            or (
                self.last_alert
                and (self.last_alert.phase != "alert" or self.last_alert.index > self.groups)
            )
            or (self.open_alert and not self.last_alert)
            or self.excluded > self.groups
            or self.learned > self.groups - self.excluded
            or len({r.index for r in self.candidates}) != len(self.candidates)
            or any(r.phase != "learning" or r.index > self.groups for r in self.candidates)
            or bool(self.active) != bool(self.initial)
            or (self.active and self.initial and self.active.first_at != self.initial.first_at)
            or (self.initial and self.candidates)
            or (not self.initial and (self.alerts or self.resets))
            or self.resets > self.groups - self.excluded - self.learned
            or self.excluded < sum(not row.learned for row in self.history)
            or bool(self.initial) != (self.learned >= WARMUP)
            or (self.initial and self.initial.groups != WARMUP)
            or (self.learned == WARMUP and self.active != self.initial)
            or (not self.resets and self.learned != self.groups - self.excluded)
        ):
            raise ValueError("Inconsistent traffic history")
        return self

    @property
    def learned(self) -> int:
        return self.active.groups if self.active else len(self.candidates)

    @property
    def last(self) -> Window | None:
        return self.history[-1] if self.history else None

    def review(self, decision: Decision, now: int) -> bool:
        if decision.scope != self.scope:
            raise ValueError("Wrong scope")
        for review in self.reviews:
            if review.index == decision.index:
                if review.reason == decision.reason:
                    return False
                raise ValueError("Observation has already been reviewed")
        row = next((w for w in self.history if w.index == decision.index), self.last_alert)
        if not row:
            raise ValueError("Observation unavailable")
        event = Review.from_window(decision, row, now)
        self.reviews = [*self.reviews, event][-MAX_REVIEWS:]
        return True

    def neighbor(self, row: Window, now: int) -> Review | None:
        """Local 1-nearest-neighbour advice with abstention. Never alter the score."""
        if row.phase not in ("watch", "alert"):
            return None
        choices = []
        for review in self.reviews:
            if (
                review.index >= row.index
                or not 0 <= now - review.at < VALID_FOR
                or review.at > row.at
                or review.reason == "unresolved"
            ):
                continue
            distance = review.distance(row)
            if distance is not None and distance <= 2:
                choices.append((distance, review))
        if not choices or len({r.reason for _, r in choices}) != 1:
            return None
        return min(choices, key=lambda pair: (pair[0], -pair[1].index))[1]

    def rhythm(self) -> dict | None:
        """Compare only with earlier dates at this UTC time, one vote per day."""
        row = self.last
        if not row or (mix := daily_mix(row)) is None:
            return None
        slot = row.at // SECONDS
        prior = [
            p
            for p in self.periods
            if 0 < slot - p.slot <= DAYS * PER_DAY
            and (slot - p.slot) % PER_DAY == 0
            and p.groups >= MIN_PERIOD_GROUPS
        ]
        if len(prior) < MIN_DAYS:
            return None
        return {
            "hour": (slot % PER_DAY) * 2,
            "days": len(prior),
            "similar": sum(p.similar(mix) for p in prior),
        }

    def remember_period(self, row: Window) -> None:
        slot = row.at // SECONDS
        if self.periods and self.periods[-1].slot > slot:
            # The clock went back across a bucket. Never use future examples.
            self.periods = []
        while self.periods and self.periods[0].slot < slot - DAYS * PER_DAY:
            self.periods.pop(0)
        mix = daily_mix(row)
        if mix is None:
            return
        if self.periods and self.periods[-1].slot == slot:
            bucket = self.periods[-1]
            bucket.groups += 1
            bucket.mix = [x + y for x, y in zip(bucket.mix, mix, strict=True)]
        else:
            self.periods.append(Period(slot=slot, groups=1, mix=mix))

    def rollback(self) -> None:
        """Owner-only recovery. Never erase counts, unresolved alerts or evidence."""
        if not self.initial or self.active == self.initial:
            raise ValueError("No previous reference")
        self.active = self.initial
        self.trend = Trend()
        self.resets += 1

    @staticmethod
    def confirmed(changes: list[Change]) -> bool:
        return any(c.consecutive >= c.required for c in changes)

    def sustained(self, point: Point, *, continuous: bool) -> dict[str, Change]:
        if not continuous:
            self.trend.interrupt()
        if any(point.values[k] for k in ("failed", "rejected", "edge")):
            self.trend.interrupt()
            return {}
        if self.trend.streak == SPAN and self.initial:
            past = self.history[-SPAN]
            if (mix := daily_mix(past)) is not None:
                self.trend.advance(mix, approved=past.learned and not self.open_alert)
        self.trend.streak = min(SPAN, self.trend.streak + 1)
        if self.trend.streak < SPAN or not self.initial:
            return {}
        recent = [daily_mix(w) for w in self.history[1 - SPAN :]]
        recent.append([int(point.values[k]) for k in ACTIONS])
        return {
            key: Change(
                metric=key,
                expected=proof.expected,
                observed=point.values[key],
                limit=proof.limit,
                against="sustained",
                support=proof,
            )
            for key, proof in self.trend.compare(recent).items()
        }

    def score(self, point: Point, now: int, *, continuous: bool) -> Window:
        """Always score before learning. Keep findings out of both references."""
        previous = self.last
        pending = self.open_alert
        changes: dict[str, Change] = {}
        if self.initial and self.active:
            for ref, initial in ((self.active, False), (self.initial, True)):
                for change in deviations(point, ref, initial=initial):
                    changes.setdefault(change.metric, change)

        rolling = self.sustained(point, continuous=continuous)
        if changes or rolling:
            if continuous and previous:
                prior = {c.direction: c.consecutive for c in previous.changes if not c.support}
                for change in changes.values():
                    change.consecutive = min(3, prior.get(change.direction, 0) + 1)
            changes.update(rolling)
            phase = "alert" if pending or self.confirmed(list(changes.values())) else "watch"
            if phase == "alert" and not pending:
                self.alerts += 1
        elif hold_reason(point.values["failed"], point.values["edge"], point.values["rejected"]):
            # A fault or a concentrated run of denials never seeds the baseline,
            # even if a cold model cannot yet estimate a statistical deviation.
            phase = "excluded"
        elif pending and (not previous or previous.phase != "recovering" or not continuous):
            phase = "recovering"
        elif pending:
            phase = "recovered"
        else:
            phase = "normal" if self.initial else "learning"

        self.groups += 1
        row = Window(
            index=self.groups,
            at=now,
            values=point,
            phase=phase,
            changes=list(changes.values()),
            learned=phase in ("learning", "normal"),
        )
        if phase == "learning":
            row = self._warmup(row)
        elif row.learned:
            self.active = self.active.learn(point, now)
        else:
            self.excluded += 1
        if phase == "alert":
            self.open_alert = True
            self.last_alert = row
        elif phase == "recovered":
            # Never enqueue the lead-up to a confirmed change for future learning.
            self.trend.interrupt()
            self.open_alert = False
        self.history = [*self.history, row][-HISTORY:]
        self.remember_period(row)
        return row

    def _warmup(self, row: Window) -> Window:
        rows = [*self.candidates, row]
        if len(rows) < WARMUP:
            self.candidates = rows
            return row
        excluded = atypical(rows)
        if not excluded:
            self.initial = self.active = seed_reference(rows)
            self.candidates = []
            return row.model_copy(update={"phase": "ready"})

        def mark(item: Window) -> Window:
            if item.index not in excluded:
                return item
            return item.model_copy(update={"phase": "outlier", "learned": False})

        self.excluded += len(excluded)
        self.candidates = [r for r in rows if r.index not in excluded]
        self.history = [mark(item) for item in self.history]
        return mark(row)
