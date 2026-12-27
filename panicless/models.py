"""Contracts for the first, single-requirement release comparison."""

from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PositiveInt,
    field_validator,
    model_validator,
)

type Profile = Literal["web", "onion"]
type Decision = Literal["allow", "deny"]
type Route = Literal["local-http", "isolated-tor", "simulation", "unavailable"]
type Name = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^\S+$")]
# Opaque owner-local identifiers only. No URLs, filesystem paths or query strings.
type EvidenceRef = Annotated[str, Field(max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")]
type EventType = Literal["org.example.panicless.check.observed.v1"]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Profiled(Record):
    profiles: list[Profile]

    @field_validator("profiles")
    @classmethod
    def unique_profiles(cls, values: list[Profile]) -> list[Profile]:
        if not values or len(set(values)) != len(values):
            raise ValueError("Нужен хотя бы один профиль, без повторов")
        return values


class Project(Profiled):
    project: Name
    environment: Name
    source: Name
    package: Name
    binding_revision: PositiveInt
    requirement: Name
    tests: dict[Name, Name]
    public_tls_required: bool = False
    policy_id: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9._-]{0,62}$")


class Release(Profiled):
    project: Name
    environment: Name
    deployment: Name
    build: Name
    sequence: PositiveInt = Field(le=2**63 - 1)
    state: Literal["completed"]
    transport: dict[Profile, Route] = Field(default_factory=dict)

    @field_validator("transport")
    @classmethod
    def validate_routes(cls, routes: dict[Profile, Route]) -> dict[Profile, Route]:
        if routes.get("web") == "isolated-tor" or routes.get("onion") == "local-http":
            raise ValueError("Неприменимый транспорт для этого входа")
        return routes


class Case(Record):
    id: Name
    subject: Literal["authenticated"]
    expected: Decision


class Requirement(Record):
    id: Name
    title: str
    cases: list[Case] = Field(min_length=1)
    on_missing: Literal["insufficient_data"]


class Package(Profiled):
    format: Literal["panicless.package.v1"]
    id: Name
    version: Name
    license: Name
    maintainers: list[Name]
    requires: list[EventType] = Field(min_length=1)
    mode: Literal["observe"]
    required_fields: list[Literal["subject", "observed_decision"]]
    requirements: list[Requirement] = Field(min_length=1, max_length=1)

    @model_validator(mode="after")
    def consistent(self):
        cases = self.requirements[0].cases
        fields = {"subject", "observed_decision"}
        if (
            set(self.required_fields) != fields
            or len(self.required_fields) != len(fields)
            or len({c.id for c in cases}) != len(cases)
            or len(set(self.requires)) != len(self.requires)
        ):
            raise ValueError("Ambiguous cases, capabilities or input fields")
        return self


class Observation(Record):
    project: Name
    environment: Name
    ingress: Profile
    deployment: Name
    build: Name
    run_id: Name
    attempt: PositiveInt
    package: Name
    requirement: Name
    binding_revision: PositiveInt
    subject: Literal["authenticated"]
    case: Name
    test_id: Name
    outcome: Literal["passed", "failed", "error", "skipped"]
    observed_decision: Decision | None = None
    evidence_ref: EvidenceRef


class Event(Record):
    specversion: Literal["1.0"]
    source: Name
    id: Name
    type: EventType
    time: AwareDatetime
    datacontenttype: Literal["application/json"]
    data: Observation
