"""Local operator storage. Keep the existing check CLI usable without a server."""

import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Literal

from pydantic import Field

from .models import Name, Record

Role = Literal["viewer", "developer", "owner"]


class Scope(Record):
    project: Name
    environment: Name


class Grant(Scope):
    role: Role
    actor: str = Field(default="local", pattern="^[a-z][a-z0-9_-]{0,31}$")

    def require(self, role: Role):
        order = ["viewer", "developer", "owner"]
        if order.index(self.role) < order.index(role):
            raise PermissionError("Insufficient role")


def filename(state: Path) -> Path:
    path = state / "panicless.sqlite3"
    if path.is_symlink() or state.is_symlink():
        raise OSError("Untrusted storage")
    return path


VERSION = 1


def check_schema(db: sqlite3.Connection) -> int:
    """Version zero is the unversioned schema of earlier local releases."""
    value = db.execute("PRAGMA user_version").fetchone()[0]
    if value not in (0, VERSION):
        raise ValueError("Unsupported history schema")
    return value


@contextmanager
def database(state: Path, *, write=False):
    """Existing owner-controlled database only. Never initialize on a read."""
    path = filename(state)
    if not path.is_file():
        raise ValueError("No release history")
    mode = "rw" if write else "ro"
    uri = path.absolute().as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema = OFF")
        check_schema(db)
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


def lookup(db: sqlite3.Connection, key: Scope) -> int:
    result = db.execute(
        "SELECT id FROM scopes WHERE project=? AND environment=?", (key.project, key.environment)
    ).fetchone()
    if not result:
        raise ValueError("Unknown project or environment")
    return result["id"]


def recent(db, scope: int, limit=30) -> list[dict]:
    return [
        json.loads(row["body"])
        for row in db.execute(
            """SELECT p.body FROM releases r JOIN reports p ON p.release_id=r.id
               WHERE r.scope=? AND p.revision=(SELECT max(revision)
                   FROM reports WHERE release_id=r.id)
               ORDER BY r.sequence DESC LIMIT ?""",
            (scope, limit),
        )
    ]


def current(db, scope: int) -> dict:
    reports = recent(db, scope, limit=1)
    if not reports:
        raise ValueError("No releases")
    return reports[0]


def has_table(db, name: str) -> bool:
    return (
        db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        is not None
    )
