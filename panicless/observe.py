"""Portable, bounded JSONL adapter for a single owner-assigned release and ingress."""

import json
import os
import select
import time
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path

from .inputs import present, read_input, unique_json
from .models import Name, Profile, Record
from .output import publish_pair
from .sdk import MAX_LINE
from .stream.checkpoint import LIMIT, owner, restore, save
from .stream.model import SIZE, Decision, Reason
from .stream.monitor import STALE, Monitor, Snapshot
from .stream.report import dashboard
from .stream.signals import Event
from .workspace import Grant, current, database, lookup


class Rejected:
    """Out-of-scope envelope, never part of a traffic group."""


def identity(report: dict, ingress: Profile) -> str:
    if ingress not in ("web", "onion") or ingress not in report["transport"]:
        raise ValueError("Ingress is not configured")
    values = [
        "stream-v1",
        report["project"],
        report["environment"],
        ingress,
        report["deployment"],
        report["build"],
        report["package"],
        report["binding_revision"],
        report.get("controls", {}).get("digest"),
    ]
    return f"app.{ingress}." + sha256(json.dumps(values).encode()).hexdigest()


def summary(state: Path, report: dict, ingress: Profile):
    key = identity(report, ingress)
    path = state / "traffic" / key / "latest.json"
    if not present(path):
        return None
    try:
        data = unique_json(read_input(path, LIMIT))
        if not isinstance(data, dict) or type(data.get("running")) is not bool:
            raise ValueError("Invalid signal metadata")
        sample = Snapshot.model_validate(data.get("snapshot"))
        if sample.state.scope != key:
            raise ValueError("Stale scope")
        status = sample.delivery
        if not data["running"]:
            status = "stopped"
        elif not 0 <= time.time() - sample.at <= STALE:
            status = "stale"
        return dict(
            delivery=status,
            at=sample.at,
            total=sample.total,
            learned=sample.state.learned,
            alerts=sample.state.alerts,
            open=sample.state.open_alert,
            gaps=sample.state.gaps,
            rhythm=sample.state.rhythm(),
            history=[{"index": r.index, "phase": r.phase} for r in sample.state.history],
        )
    except (ValueError, OSError):
        return {"delivery": "unavailable"}


def lines(fd: int, limit: int = MAX_LINE):
    """Emit idle ticks as None. A malformed oversize line is one error, not many events."""
    buffer = bytearray()
    excessive = False
    while True:
        if not select.select([fd], [], [], 1.0)[0]:
            yield None
            continue
        chunk = os.read(fd, 8192)
        if not chunk:
            if buffer or excessive:
                yield b"" if excessive else bytes(buffer)
            break
        while chunk:
            data, end, chunk = chunk.partition(b"\n")
            excessive = excessive or len(buffer) + len(data) > limit
            if not excessive:
                buffer.extend(data)
            if end:
                yield b"" if excessive else bytes(buffer)
                buffer.clear()
                excessive = False


def consume(
    state: Path,
    actor: Grant,
    ingress: Profile,
    deployment: str,
    out: Path,
    source: Iterable[bytes | None | Rejected],
    *,
    review: int | None = None,
    reason: Reason | None = None,
    rollback: bool = False,
):
    actor.require("owner")
    if (review is None) != (reason is None) or (review is not None and rollback):
        raise ValueError("Choose one operation")
    with database(state) as db:
        scope = lookup(db, actor)
        report = current(db, scope)
    if report["deployment"] != deployment:
        raise ValueError("Expected the current release")
    key = identity(report, ingress)
    directory = state / "traffic" / key
    if directory.parent.is_symlink() or directory.is_symlink():
        raise OSError("Untrusted storage")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    epoch = time.time() - time.monotonic()

    def now():
        return epoch + time.monotonic()

    def still_current():
        with database(state) as db:
            row = db.execute(
                "SELECT deployment FROM releases WHERE scope=? ORDER BY sequence DESC LIMIT 1",
                (scope,),
            ).fetchone()
            return row is not None and row["deployment"] == deployment

    with owner(directory) as path:
        profile = restore(path, key)
        monitor = Monitor(profile, now())
        start_invalid = profile.invalid
        last = 0.0

        def write(stamp: float, running: bool):
            snap = monitor.snapshot(stamp)
            if monitor.dirty:
                save(path, profile.model_dump_json().encode())
                monitor.dirty = False
            latest = {"running": running, "snapshot": snap.model_dump()}
            save(directory / "latest.json", json.dumps(latest).encode())
            html = dashboard(snap, project=report["project"], build=report["build"])
            if not running:
                html = html.replace(
                    "<main>", "<main><p class='meta'>Сбор завершён. Данные на момент снимка.</p>", 1
                )
            publish_pair(out, "traffic", latest, html)

        if rollback:
            profile.rollback()
            monitor.dirty = True
        elif review is not None:
            decision = Decision(scope=key, index=review, reason=reason)
            monitor.dirty = profile.review(decision, int(now()))
        else:
            try:
                for raw in source:
                    stamp = now()
                    # Never train a full group after switching the current release.
                    if (
                        stamp - last >= 1 or len(monitor.batch) == SIZE - 1
                    ) and not still_current():
                        return 2
                    if isinstance(raw, Rejected):
                        monitor.reject()
                    elif raw is None:
                        monitor.tick(stamp)
                    else:
                        try:
                            if len(raw) > MAX_LINE:
                                raise ValueError("Oversize")
                            event = Event.model_validate(unique_json(raw))
                        except ValueError:
                            monitor.invalidate(stamp)
                        else:
                            monitor.observe(event, stamp)
                    if stamp - last >= 1:
                        write(stamp, True)
                        last = stamp
            finally:
                monitor.close()
                write(now(), False)
            return (
                2
                if (
                    monitor.degraded
                    or monitor.signal is None
                    or monitor.stale
                    or profile.invalid > start_invalid
                    or not still_current()
                )
                else 0
            )
        write(now(), False)
    return 0


FOLLOW_LIMIT = 1024


class Envelope(Record):
    project: Name
    environment: Name
    ingress: Profile
    deployment: Name
    build: Name
    event: Event


def follow(
    state: Path,
    actor: Grant,
    ingress: Profile,
    deployment: str | None,
    out: Path,
    source: Iterable[bytes | None],
):
    """Open a new owner checkpoint at cutover. Untagged or delayed rows are excluded."""
    actor.require("owner")

    def head():
        with database(state) as db:
            return current(db, lookup(db, actor))

    live = head()
    if deployment is not None and live["deployment"] != deployment:
        raise ValueError("Initial deployment is stale")
    stream = iter(source)
    rejected = False
    pending = None
    finished = False

    def segment():
        nonlocal pending, finished, rejected
        while True:
            if pending is None:
                try:
                    raw = next(stream)
                except StopIteration:
                    finished = True
                    return
            else:
                raw = pending
                pending = None
            if raw is None:
                if head()["deployment"] != live["deployment"]:
                    return
                yield None
                continue
            try:
                if len(raw) > FOLLOW_LIMIT:
                    raise ValueError("Oversize")
                msg = Envelope.model_validate(unique_json(raw))
                if (msg.project, msg.environment, msg.ingress) != (
                    actor.project,
                    actor.environment,
                    ingress,
                ):
                    raise ValueError("Another source")
                if msg.deployment != live["deployment"]:
                    if msg.deployment == head()["deployment"]:
                        pending = raw
                        return
                    raise ValueError("Delayed or unknown release")
                if live["build"] != msg.build:
                    raise ValueError("Unexpected build")
            except ValueError:
                rejected = True
                yield Rejected()
            else:
                yield msg.event.model_dump_json().encode()

    while not finished:
        code = consume(state, actor, ingress, live["deployment"], out, segment())
        updated = head()
        if updated["deployment"] == live["deployment"]:
            return 2 if rejected else code
        live = updated
    return 2
