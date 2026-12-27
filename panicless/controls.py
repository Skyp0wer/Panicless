"""Non-executable release checks. Rules select a bounded, built-in evaluator."""

import json
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from .activity import Rate
from .inputs import present, read_input, unique_json
from .models import Name, Profile, Profiled, Record, Release

type Key = Annotated[str, Field(pattern=r"^[a-z][a-z0-9._-]{0,62}$")]
type Kind = Literal["coverage", "nosniff", "waf", "transport", "business", "public-tls"]


class Rule(Record):
    id: Key
    kind: Kind
    group: Key | None = None
    minimum: int = Field(default=1, ge=1, le=100_000)

    @model_validator(mode="after")
    def applicable(self) -> Self:
        if (self.kind == "nosniff") != bool(self.group):
            raise ValueError("Only header checks have response groups")
        if self.minimum != 1 and self.kind not in ("nosniff", "business", "coverage"):
            raise ValueError("No sample threshold for this check")
        return self


class Controls(Profiled):
    format: Literal["panicless.controls.v1"]
    id: Key
    version: str = Field(pattern=r"^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}$")
    mode: Literal["observe"]
    rules: list[Rule] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def distinct(self) -> Self:
        if len({r.id for r in self.rules}) != len(self.rules) or len(
            {(r.kind, r.group) for r in self.rules}
        ) != len(self.rules):
            raise ValueError("Ambiguous controls")
        return self

    @property
    def digest(self) -> str:
        data = json.dumps(self.model_dump(), sort_keys=True, separators=(",", ":"))
        return sha256(data.encode()).hexdigest()

    @classmethod
    def load(cls, path: Path, track: str, profiles: list[Profile]) -> Self:
        policy = cls.model_validate(unique_json(read_input(path)))
        if policy.id != track or not set(profiles) <= set(policy.profiles):
            raise ValueError("Incompatible policy")
        return policy


class Signals(Record):
    nosniff: dict[Key, Rate] = Field(default_factory=dict, max_length=64)
    public_tls: bool | None = None

    @model_validator(mode="after")
    def populated(self) -> Self:
        if not self.nosniff and self.public_tls is None:
            raise ValueError("Empty signal set")
        return self


class Receipts(Record):
    project: Name
    environment: Name
    deployment: Name
    build: Name
    profiles: dict[Profile, Signals] = Field(min_length=1)


def read_signals(folder: Path, release: Release, policy: Controls | None) -> dict:
    path = folder / "signals.json"
    if not present(path):
        return {}
    if not policy:
        raise ValueError("No policy for supplementary observations")
    data = Receipts.model_validate(unique_json(read_input(path)))
    if any(
        getattr(data, k) != getattr(release, k)
        for k in ("project", "environment", "deployment", "build")
    ) or not data.profiles.keys() <= set(release.profiles):
        raise ValueError("Wrong deployment")
    for profile, signals in data.profiles.items():
        if profile == "onion" and signals.public_tls is not None:
            raise ValueError("Inapplicable TLS signal")
    return {k: v.model_dump() for k, v in data.profiles.items()}


def merge_signals(old: dict, new: dict) -> dict:
    result = old.copy()
    for profile, observation in new.items():
        if result.setdefault(profile, observation) != observation:
            raise ValueError("Conflicting control evidence")
    return result


def _counts(rule: Rule, profile: Profile, report: dict, data: Signals) -> tuple[int, int, int]:
    """Passed, observed, required. Never infer a successful check from an empty list."""
    if rule.kind == "coverage":
        rows = [r for r in report["checks"] if r["ingress"] == profile]
        total = sum(r["status"] in ("violation", "passed") for r in rows)
        return total, total, max(rule.minimum, len(rows))
    if rule.kind == "business":
        activity = report.get("activity", {}).get(profile, {})
        total = len(activity.get("window", {}).get("checks", {}))
        return total - len(activity.get("failed", [])), total, rule.minimum
    if rule.kind == "nosniff":
        metric = data.nosniff.get(rule.group)
        if metric:
            return metric.hits, metric.total, rule.minimum
        return 0, 0, rule.minimum
    if rule.kind == "transport":
        ok = int(report["transport"][profile]["status"] == "passed")
        return ok, ok, 1
    if rule.kind == "waf":
        ok = int(profile in report.get("waf_by_ingress", {}))
        return ok, ok, 1
    if profile != "web":
        return 0, 0, 0
    return int(data.public_tls is True), int(data.public_tls is not None), 1


def evaluate(policy: Controls, report: dict, samples: dict) -> dict:
    results = []
    for profile in report["transport"]:
        if profile not in policy.profiles:
            raise ValueError("Profile is not supported")
        data = Signals.model_validate(samples[profile]) if profile in samples else None
        for rule in policy.rules:
            if data is None and rule.kind in ("nosniff", "public-tls"):
                required = 0 if rule.kind == "public-tls" and profile != "web" else rule.minimum
                matched = total = 0
            else:
                matched, total, required = _counts(rule, profile, report, data)
            status = "passed"
            if not required:
                status = "not_applicable"
            elif matched != total:
                status = "violation"
            elif total < required:
                status = "insufficient_data"
            results.append(
                dict(
                    id=rule.id,
                    kind=rule.kind,
                    group=rule.group,
                    ingress=profile,
                    matched=matched,
                    total=total,
                    minimum=required,
                    status=status,
                )
            )
    return {
        "id": policy.id,
        "version": policy.version,
        "digest": policy.digest,
        "samples": samples,
        "results": results,
    }


def findings(report: dict) -> tuple[bool, bool]:
    """Issues and missing evidence may coexist on the same deployment."""
    states = {c["status"] for c in report.get("controls", {}).get("results", [])}
    states.update(t["public_tls"] for t in report["transport"].values())
    issue = bool(
        report["violations"]
        or "violation" in states
        or any(a["failed"] for a in report.get("activity", {}).values())
    )
    return issue, bool(report["missing"] or "insufficient_data" in states)


def gate(report: dict) -> int:
    """Optional CI decision. Core evidence and business failures cannot be waived here."""
    issue, missing = findings(report)
    return 1 if issue else 2 if missing else 0


def transport_gap(report: dict) -> bool:
    routes = report.get("transport", {})
    return not routes or any(t["status"] != "passed" for t in routes.values())


def coverage(report: dict) -> int:
    """The operational view also needs real transport evidence for every declared ingress."""
    return gate(report) or (2 if transport_gap(report) else 0)
