"""A single bounded, atomic checkpoint on an owner-only volume."""

import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

from ..inputs import present, read_input, unique_json
from .model import SCOPE, Scope, State

LIMIT = 512 * 1024


@contextmanager
def owner(directory: Path):
    # The demo service runs on Linux. No HTTP endpoint can reset the profile.
    import fcntl

    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK
    with os.fdopen(os.open(directory / "owner.lock", flags, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory / "profile.json"


def restore(path: Path, expected: Scope = SCOPE) -> State:
    if not present(path):
        return State(scope=expected)
    return decode(read_input(path, LIMIT), expected)


def decode(raw: bytes, expected: Scope) -> State:
    """Check the exact bytes that the caller will reuse or publish."""
    state = State.model_validate(unique_json(raw))
    if state.scope != expected:
        raise ValueError("Traffic profile belongs to a different source")
    return state


def save(path: Path, payload: bytes):
    if len(payload) > LIMIT:
        raise ValueError("Checkpoint is too large")
    with NamedTemporaryFile(dir=path.parent, delete_on_close=False) as tmp:
        tmp.write(payload)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp.close()
        os.replace(tmp.name, path)
