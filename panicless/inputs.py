"""Read bounded, regular input files from an owner-controlled directory."""

import json
import math
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

RECORD_LIMIT = 64 * 1024
CONFIG_LIMIT = 2 * 1024 * 1024
EVENT_LIMIT = 16 * 1024 * 1024
MAX_EVENTS = 10_000


def present(path: Path) -> bool:
    # Treat a broken symlink as a rejected input, never as an absent optional source.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Повтор поля в данных проверки")
    return result


def _finite(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Ожидается конечное число JSON")
    return value


def unique_json(raw: bytes | str):
    """Reject duplicate keys and non-finite numbers at any depth."""
    try:
        return json.loads(
            raw, object_pairs_hook=_unique, parse_constant=_finite, parse_float=_finite
        )
    except RecursionError as exc:
        raise ValueError("Слишком глубокая вложенность JSON") from exc


@contextmanager
def _regular(path: Path, limit: int) -> Iterator[BinaryIO]:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("Ожидается обычный локальный файл в пределах лимита")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        after = os.fstat(stream.fileno())
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise ValueError("Источник изменился при открытии")
        yield stream


def read_input(path: Path, limit: int = RECORD_LIMIT) -> bytes:
    with _regular(path, limit) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Превышен размер файла")
    return data


def event_lines(path: Path) -> Iterator[bytes]:
    total = 0
    with _regular(path, EVENT_LIMIT) as stream:
        for index, line in enumerate(iter(lambda: stream.readline(RECORD_LIMIT + 1), b""), 1):
            total += len(line)
            if index > MAX_EVENTS or len(line) > RECORD_LIMIT or total > EVENT_LIMIT:
                raise ValueError("Превышен лимит событий")
            yield line
