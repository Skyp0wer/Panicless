"""Separate activation choices from owner-authored input and from learned profiles."""

from typing import Annotated, Self

from pydantic import Field, model_validator

from ..models import Record
from ..stream.survey import Mode
from .routes import Bindings, Route
from .settings import Installation

SHOP = Bindings(
    session_cookie="myshop_session",
    routes=[
        Route(operation="shop.home", method="GET", path="/", action="home"),
        Route(operation="shop.catalog", method="GET", path="/api/products", action="read"),
        Route(operation="shop.session", method="GET", path="/api/me", action="session"),
        Route(operation="shop.login", method="POST", path="/api/login", action="login"),
        Route(operation="shop.logout", method="POST", path="/api/logout", action="logout"),
        Route(operation="shop.orders", method="GET", path="/api/orders", action="list"),
        Route(operation="shop.checkout", method="POST", path="/api/orders", action="write"),
        Route(
            operation="shop.export",
            method="GET",
            path="/api/orders/export",
            action="export",
            roles={"viewer": "deny", "manager": "allow"},
        ),
    ],
)


def operations(config: Installation) -> Bindings:
    return SHOP if config.application.example else config.bindings


def eligible(group: Bindings, r: Route) -> bool:
    return (
        group.session_cookie is not None
        and r.method == "GET"
        and r.action in ("list", "export")
        and set(r.roles.values()) == {"allow", "deny"}
    )


def declarations(config: Installation) -> dict:
    bindings = operations(config)
    return dict(
        cookie=bindings.session_cookie,
        routes={
            r.key: dict(
                index=i,
                name=r.operation,
                roles=sorted(r.roles),
                expected=[r.roles[k] for k in sorted(r.roles)],
                eligible=eligible(bindings, r),
            )
            for i, r in enumerate(bindings.routes, 1)
        },
    )


class Policy(Record):
    mode: Mode
    approved: list[Annotated[int, Field(ge=1, le=128)]] = Field(
        default_factory=list, max_length=128
    )
    review: str | None = Field(default=None, pattern=r"^[a-f0-9]{20}$")

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (
            self.approved != sorted(set(self.approved))
            or bool(self.approved) != (self.review is not None)
            or self.approved
            and self.mode not in ("protect", "strict")
        ):
            raise ValueError("Invalid activation")
        return self

    def check(self, config: Installation):
        group = operations(config)
        if any(
            i > len(group.routes) or not eligible(group, group.routes[i - 1]) for i in self.approved
        ):
            raise ValueError("Unbound operations")
        if (
            not self.approved
            and self.mode in ("protect", "strict")
            and not (config.application.example and self.mode == "protect")
        ):
            raise ValueError("Empty approval")

    def legacy(self, config):
        return bool(config.application.example and self.mode in ("protect", "strict"))


def initial(config: Installation) -> Policy:
    return Policy(mode="protect" if config.application.example else "learn")
