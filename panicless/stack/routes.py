"""Explicit local bindings, not an authorization server or a set of test targets."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from ..inputs import CONFIG_LIMIT, read_input, unique_json
from ..models import Record
from ..sdk import OPERATION, ROLE, SLOTS

type Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
type Kind = Literal[
    "home", "read", "session", "login", "logout", "list", "write", "export", "other"
]
type PathSpec = Annotated[
    str, Field(pattern=r"^/(?:[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)?$", max_length=144)
]
CONTROL = "/__panicless_check__"


def reserved(path: str) -> bool:
    return path == CONTROL or path.startswith(("/nginx_status", "/healthz", "/metrics/nginx"))


class Route(Record):
    operation: str = Field(max_length=74)
    method: Method
    path: PathSpec
    action: Kind
    roles: dict[str, Literal["allow", "deny"]] = Field(default_factory=dict, max_length=16)

    @model_validator(mode="after")
    def check(self) -> Self:
        if (
            not OPERATION.fullmatch(self.operation)
            or reserved(self.path)
            or any(not ROLE.fullmatch(r) for r in self.roles)
        ):
            raise ValueError("Invalid operation or role")
        return self

    @property
    def key(self):
        return f"{self.method}:{self.path}"

    @property
    def slot(self):
        return SLOTS[self.action]


class Bindings(Record):
    schema_version: Literal[1] = 1
    routes: list[Route] = Field(default_factory=list, max_length=128)
    session_cookie: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,47}$")

    @field_validator("routes")
    @classmethod
    def unique(cls, routes):
        if len({r.key for r in routes}) != len(routes) or len({r.operation for r in routes}) != len(
            routes
        ):
            raise ValueError("Duplicate route or operation")
        return routes

    @classmethod
    def read(cls, path: Path):
        return cls.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))
