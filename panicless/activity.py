"""Optional local business checks and descriptive comparisons at a pinned release."""

from pathlib import Path
from typing import Annotated, Self

from pydantic import Field, model_validator

from .inputs import present, read_input, unique_json
from .models import EvidenceRef, Name, Profile, Record, Release

MIN_COUNT = 20
DELTA_PP = 20
type Key = Annotated[str, Field(pattern=r"^[a-z][a-z0-9._-]{0,62}$")]
type Count = Annotated[int, Field(ge=0, le=2**63 - 1)]
type HTTPStatus = Annotated[int, Field(ge=100, le=599)]


class Rate(Record):
    hits: Count
    total: Count

    @model_validator(mode="after")
    def valid_rate(self) -> Self:
        if self.hits > self.total:
            raise ValueError("Числитель превышает объём наблюдений")
        return self


class BusinessCheck(Record):
    id: str = Field(pattern="^[a-f0-9]{32}$")
    expected: HTTPStatus
    status: HTTPStatus
    body_ok: bool
    reached: bool

    @property
    def passed(self) -> bool:
        return self.status == self.expected and self.body_ok and self.reached


class Window(Record):
    baseline: EvidenceRef
    policy_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    cohort: Key
    metrics: dict[Key, Rate] = Field(min_length=1, max_length=32)
    checks: dict[Key, BusinessCheck] = Field(default_factory=dict, max_length=64)


class Activity(Record):
    project: Name
    environment: Name
    deployment: Name
    build: Name
    profiles: dict[Profile, Window] = Field(min_length=1)


def read_activity(directory: Path, release: Release) -> dict[Profile, Window]:
    path = directory / "activity.json"
    if not present(path):
        return {}
    data = Activity.model_validate(unique_json(read_input(path)))
    if any(
        getattr(data, k) != getattr(release, k)
        for k in ("project", "environment", "deployment", "build")
    ) or not data.profiles.keys() <= set(release.profiles):
        raise ValueError("Наблюдения относятся к другому выпуску или входу")
    return data.profiles


def compare(rate: Rate, prior: Rate | None, *, anchor: bool, eligible: bool) -> dict:
    result = {
        "status": "insufficient_data",
        "delta_pp": None,
        "reference": prior.model_dump() if prior else None,
    }
    if not eligible:
        return result | {"reason": "incompatible"}
    if rate.total < MIN_COUNT or (prior and prior.total < MIN_COUNT):
        return result | {"reason": "small_sample"}
    if anchor:
        return result | {"status": "baseline"}
    if prior is None:
        return result | {"reason": "missing_baseline"}
    # Exact inclusive threshold. Round only the displayed change in percentage points.
    difference = (rate.hits * prior.total - prior.hits * rate.total) * 100
    denominator = rate.total * prior.total
    return result | {
        "status": "deviation" if abs(difference) >= DELTA_PP * denominator else "stable",
        "delta_pp": round(difference / denominator, 1),
    }


def analyze(window: Window, ingress: Profile, current: dict, reference: dict | None) -> dict:
    """Compare only like-for-like data. A failed anchor cannot become the norm."""
    anchor = current["deployment"] == window.baseline
    failed = [key for key, check in window.checks.items() if not check.passed]
    old = (reference or {}).get("activity", {}).get(ingress)
    route = current["transport"][ingress]["route"]
    eligible = route not in {"unavailable", "simulation"}
    previous = {}
    if anchor:
        eligible = (
            eligible
            and not failed
            and all(c["status"] == "passed" for c in current["checks"] if c["ingress"] == ingress)
        )
    elif old:
        prior = Window.model_validate(old["window"])
        eligible = eligible and (
            prior.baseline == window.baseline
            and prior.cohort == window.cohort
            and prior.policy_sha256 == window.policy_sha256
            and reference["transport"][ingress]["route"] == route
            and not old["failed"]
        )
        if eligible:
            previous = prior.metrics
    analysis = {}
    for key, rate in window.metrics.items():
        valid = eligible
        if key in previous:
            summary = old["analysis"][key]
            valid = summary["status"] == "baseline" or summary.get("reason") == "small_sample"
        analysis[key] = compare(rate, previous.get(key), anchor=anchor, eligible=valid)
    return {
        "window": window.model_dump(),
        "failed": failed,
        "analysis": analysis,
        "baseline_revision": reference["revision"] if old and eligible else None,
        "threshold_pp": DELTA_PP,
        "minimum": MIN_COUNT,
    }
