"""Validate the demo proxy's three local control observations."""

from pathlib import Path
from typing import Literal

from pydantic import Field, NonNegativeInt, field_validator

from .inputs import present, read_input, unique_json
from .models import Decision, Name, Profile, Record, Release

# Each control must show the expected change in the application's request count.
_SEQUENCE = (
    ("shop-v1", "allow", 200, 1),
    ("shop-control-v1", "deny", 403, 0),
    ("shop-v1", "allow", 200, 1),
)


class Control(Record):
    id: str = Field(pattern=r"^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$")
    policy: Name
    decision: Decision
    status: int
    before: NonNegativeInt
    after: NonNegativeInt


class WafEvidence(Record):
    project: Name
    environment: Name
    deployment: Name
    build: Name
    ingress: Profile
    engine: Literal["modsecurity-crs"]
    version: Literal["4.32.0"]
    controls: list[Control] = Field(min_length=3, max_length=3)

    @field_validator("controls")
    @classmethod
    def check_controls(cls, controls: list[Control]) -> list[Control]:
        if len({c.id for c in controls}) != len(controls):
            raise ValueError("Повтор идентификатора операции WAF")
        count = controls[0].before
        for control, expected in zip(controls, _SEQUENCE, strict=True):
            actual = (
                control.policy,
                control.decision,
                control.status,
                control.after - control.before,
            )
            if control.before != count or actual != expected:
                raise ValueError("Не подтверждена последовательность проверок WAF")
            count = control.after
        return controls


def read_waf(directory: Path, release: Release) -> dict:
    by_profile = {}
    names = ["waf.json", *(f"waf-{ingress}.json" for ingress in release.profiles)]
    if any(path.name not in names for path in directory.glob("waf-*.json")):
        raise ValueError("Неизвестный источник результатов WAF")
    for name in names:
        path = directory / name
        if not present(path):
            continue
        data = WafEvidence.model_validate(unique_json(read_input(path)))
        if (
            data.project != release.project
            or data.environment != release.environment
            or data.deployment != release.deployment
            or data.build != release.build
            or data.ingress not in release.profiles
            or data.ingress in by_profile
            or path.name not in {"waf.json", f"waf-{data.ingress}.json"}
        ):
            raise ValueError("Результаты WAF не соответствуют выпуску")
        by_profile[data.ingress] = data.model_dump()
    return by_profile


def merge_waf(saved: dict, incoming: dict) -> dict:
    by_profile = dict(saved.get("waf_by_ingress", {}))
    if not by_profile and (old := saved.get("waf_evidence")):
        by_profile[old["ingress"]] = old
    for profile, data in incoming.items():
        if profile in by_profile and by_profile[profile] != data:
            raise ValueError("Результаты WAF противоречат сохранённым данным")
        by_profile[profile] = data
    ids = [c["id"] for evidence in by_profile.values() for c in evidence["controls"]]
    if len(set(ids)) != len(ids):
        raise ValueError("Одна контрольная операция указана для разных входов")
    return by_profile
