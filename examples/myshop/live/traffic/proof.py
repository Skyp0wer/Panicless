"""Allow-list proof of the same access decisions on both private test transports."""

from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from panicless.models import Record

Wait = Annotated[int, Field(ge=1, le=15)]


class PauseCheck(Record):
    denials: list[Literal[403]] = Field(min_length=3, max_length=3)
    retry_after: list[Wait] = Field(min_length=2, max_length=2)
    independent: Literal[403]
    guest: Literal[401]
    manager: list[Literal[200]] = Field(min_length=2, max_length=2)
    checkout: Literal[201]
    restored: Literal[403]

    @model_validator(mode="after")
    def check_timer(self) -> Self:
        if self.retry_after[0] <= self.retry_after[1]:
            raise ValueError("Pause deadline did not decrease")
        return self


class OrderPauseCheck(Record):
    reads: list[Literal[401]] = Field(min_length=3, max_length=3)
    writes: list[Literal[422]] = Field(min_length=3, max_length=3)
    retry_after: list[Wait] = Field(min_length=2, max_length=2)
    signed_in: Literal[200]
    corrected: Literal[201]
    independent: Literal[422]
    added: int = Field(ge=1, le=1)
    restored: list[Literal[401, 422]] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def check_recovery(self) -> Self:
        if self.restored != [401, 422]:
            raise ValueError("Both original application decisions must resume")
        return self


class UnexpectedStep(Record):
    step: Literal["login", "catalog", "checkout", "orders", "export", "logout", "other"]
    status: int = Field(ge=100, le=599)
