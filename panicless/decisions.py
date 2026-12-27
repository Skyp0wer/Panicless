"""Human annotations are scoped evidence about an episode, never a test result."""

import time
from typing import Annotated, Literal, Self

from pydantic import Field, PositiveInt, model_validator

from .models import Record
from .workspace import Grant, has_table, lookup

type Resolution = Literal["investigate", "patch-ready", "false-positive", "accepted-risk"]
type Ticket = Annotated[str, Field(pattern="^[A-Z]{2,12}-[1-9][0-9]{0,8}$")]


LABELS = {
    "investigate": "В работе",
    "patch-ready": "Исправлено в коде, ждём проверку",
    "false-positive": "Ложное срабатывание",
    "accepted-risk": "Риск принят до пересмотра",
}

REASONS = {
    "check": "Нужны данные",
    "permissions": "Проверка прав",
    "mapping": "Неверная привязка теста",
    "policy": "Изменение требования",
    "code": "Исправление готово",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY, scope INTEGER NOT NULL REFERENCES scopes(id),
    episode INTEGER NOT NULL REFERENCES episodes(id), actor TEXT NOT NULL,
    role TEXT NOT NULL, at INTEGER NOT NULL, expires INTEGER, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS decisions_scope ON decisions(scope,episode,id);
"""


class Annotation(Record):
    episode: int = Field(ge=1, le=2**63 - 1)
    previous: int = Field(default=0, ge=0, le=2**63 - 1)
    decision: Resolution
    reason: Literal["check", "permissions", "mapping", "policy", "code"]
    ticket: Ticket | None = None
    review_days: PositiveInt | None = Field(default=None, le=90)

    @model_validator(mode="after")
    def check_duration(self) -> Self:
        if bool(self.review_days) != (self.decision in ("accepted-risk", "false-positive")):
            raise ValueError("A time-limited review is required for exceptions")
        if (self.decision == "patch-ready") != (self.reason == "code"):
            raise ValueError("Specify a consistent decision and reason")
        return self


def annotate(db, actor: Grant, note: Annotation) -> dict:
    actor.require("owner" if note.review_days else "developer")
    scope = lookup(db, actor)
    row = db.execute(
        "SELECT id FROM episodes WHERE scope=? AND id=? AND closed_in IS NULL",
        (scope, note.episode),
    ).fetchone()
    if not row:
        raise ValueError("Unknown or closed episode")
    last = db.execute(
        "SELECT * FROM decisions WHERE scope=? AND episode=? ORDER BY id DESC LIMIT 1",
        (scope, note.episode),
    ).fetchone()
    if last and last["body"] == note.model_dump_json() and last["actor"] == actor.actor:
        return {"id": last["id"], "changed": False}
    if note.previous != (last["id"] if last else 0):
        raise ValueError("The episode has already been reviewed")
    now = int(time.time())
    expires = now + note.review_days * 86400 if note.review_days else None
    result = db.execute(
        """INSERT INTO decisions(scope,episode,actor,role,at,expires,body)
           VALUES(?,?,?,?,?,?,?)""",
        (scope, note.episode, actor.actor, actor.role, now, expires, note.model_dump_json()),
    )
    return {"id": result.lastrowid, "changed": True}


def reviews(db, scope: int, *, limit=100):
    if not has_table(db, "decisions"):
        return []
    return [
        {**dict(r), "body": Annotation.model_validate_json(r["body"]).model_dump()}
        for r in db.execute(
            "SELECT * FROM decisions WHERE scope=? ORDER BY id DESC LIMIT ?", (scope, limit)
        )
    ]
