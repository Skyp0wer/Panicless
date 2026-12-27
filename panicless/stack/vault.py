"""Portable snapshot for one installation. Restore only into a new private directory."""

import os
import re
import time
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import Field

from .. import recovery
from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..models import Record
from ..output import publish
from ..stream.checkpoint import LIMIT
from ..stream.model import State
from ..stream.signals import Timestamp
from ..workspace import database, filename
from . import jobs, profiles, revision, rollout, watch
from .compose import Deployment, Digest
from .engine import Engine, receipt
from .settings import SetupError, Site, encode, fingerprint, private_dir, project_name, save_file

QUEUES = ("pending", "processed", "rejected", "reviewed", "receipts")
# Accept the previous format during integrity checks, without migrating obsolete state.
LEGACY_STATUS = "delivery.json"
SMALL = ("service.json",)
MEMBER = re.compile(r"^[a-f0-9]{64}\.json$")
MAX_FILES = 8000
MAX_BYTES = 1024**3


class Index(Record):
    format: Literal["panicless.site.v1"] = "panicless.site.v1"
    at: Timestamp
    active: Deployment
    files: dict[str, Digest] = Field(min_length=1, max_length=MAX_FILES)


def _members(directory):
    total = 0
    files = {}
    for root, dirs, names in os.walk(directory, followlinks=False, onerror=fail):
        parent = Path(root)
        for folder in dirs:
            child = parent / folder
            rel = child.relative_to(directory).as_posix()
            known = rel in (*QUEUES, "profiles", "history", "history/traffic") or bool(
                re.fullmatch(rf"history/traffic/{recovery.APP}", rel)
            )
            if (
                not known
                or child.is_symlink()
                or not child.is_dir()
                or len(child.relative_to(directory).parts) > 4
            ):
                raise ValueError("Invalid snapshot directory")
        for name in names:
            path = parent / name
            rel = path.relative_to(directory).as_posix()
            if path.is_symlink() or not path.is_file():
                raise ValueError("Invalid member")
            if rel == "manifest.json":
                continue
            if not allowed(rel):
                raise ValueError("Unknown snapshot member")
            total += path.stat().st_size
            if len(files) >= MAX_FILES or total > MAX_BYTES:
                raise SetupError("Копия слишком велика для формата v1.")
            files[rel] = recovery._digest(path)
    return dict(sorted(files.items()))


def fail(exc):
    raise exc


def allowed(name):
    if name in (*SMALL, LEGACY_STATUS, "profiles/web.json", "profiles/onion.json"):
        return True
    folder, sep, child = name.partition("/")
    if not sep:
        return False
    if folder == "history":
        return child in recovery.DATABASES | {"manifest.json"} or bool(
            recovery.TRAFFIC.fullmatch(child)
        )
    if folder not in QUEUES:
        return False
    return bool((MEMBER if folder == "receipts" else jobs.KEY).fullmatch(child))


def copy_control(source, dest):
    for folder in QUEUES:
        location = source / folder
        if not present(location):
            continue
        if location.is_symlink() or not location.is_dir():
            raise ValueError("Invalid job directory")
        target = private_dir(dest / folder)
        for member in location.iterdir():
            if not allowed(folder + "/" + member.name):
                raise ValueError("Unexpected job")
            save_file(target / member.name, read_input(member, CONFIG_LIMIT), create=True)
    for name in SMALL:
        if present(source / name):
            save_file(dest / name, read_input(source / name, CONFIG_LIMIT), create=True)


def validate_jobs(site):
    for name in ("pending", "processed"):
        for member in (site.data / name).glob("*.json"):
            jobs.read_job(site, member)
    for path in (site.data / "receipts").glob("*.json"):
        raw = read_input(path, CONFIG_LIMIT)
        unique_json(raw)
        job = jobs.Job.model_validate_json(raw)
        if (
            job.origin != jobs.signature(site.config)
            or not job.demo
            or job.project != jobs.demo_project(site.config)
            or fingerprint(job.cycle.model_dump()) + ".json" != path.name
        ):
            raise ValueError("Invalid receipt")
    watch.read_book(site)


def verify_binding(site, active):
    revision.require_idle(site)
    if (
        active is None
        or active.config != site.config
        or present(site.data / "restore-pending.json")
    ):
        raise SetupError("Для резервирования нужна согласованная установка. Проверьте up.")
    head = rollout.latest(site)
    if present(filename(rollout.storage(site))):
        with database(rollout.storage(site)) as db:
            if not head or db.execute("SELECT COUNT(*) FROM scopes").fetchone()[0] != 1:
                raise ValueError("Foreign history")
    if not rollout.matches(head, active.cycle):
        raise SetupError("Сначала завершите переключение выпуска.")
    return head


def capture(site: Site, destination: Path):
    active = receipt(site)
    head = verify_binding(site, active)
    validate_jobs(site)
    recovery._target(site.data, destination)
    engine = Engine(site)
    engine.connect()
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage = private_dir(Path(tmp) / "snapshot")
        if head:
            recovery.backup(rollout.storage(site), stage / "history")
        copy_control(site.data, stage)
        directory = private_dir(stage / "profiles")
        for ingress in sorted(site.config.listeners):
            data = profiles.transfer(engine, active, ingress)
            save_file(directory / (ingress + ".json"), data, create=True)
        index = Index(at=int(time.time()), active=active, files=_members(stage))
        raw = encode(index.model_dump())
        if len(raw) > CONFIG_LIMIT:
            raise ValueError("Oversized index")
        path = stage / "manifest.json"
        save_file(path, raw, create=True)
        digest = recovery._digest(path)
        if present(destination):
            raise FileExistsError("New directory required")
        stage.rename(destination)
    return dict(
        ok=True,
        kind="snapshot",
        project=site.config.project,
        sha256=digest,
        files=len(index.files),
        profiles=len(site.config.listeners),
        deployment=head["deployment"] if head else None,
    )


def inspect(source, digest):
    if source.is_symlink() or not source.is_dir() or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("Invalid snapshot")
    path = source / "manifest.json"
    raw = read_input(path, CONFIG_LIMIT)
    if sha256(raw).hexdigest() != digest:
        raise SetupError("Не совпала контрольная сумма манифеста.")
    index = Index.model_validate(unique_json(raw))
    if index.files != _members(source):
        raise SetupError("Изменён состав копии или контрольные суммы файлов.")
    expected = {"profiles/" + k + ".json" for k in index.active.config.listeners}
    if expected != {k for k in index.files if k.startswith("profiles/")}:
        raise ValueError("Missing listener")
    archived = {
        k.removeprefix("history/"): v
        for k, v in index.files.items()
        if k.startswith("history/") and k != "history/manifest.json"
    }
    if index.active.cycle:
        record = recovery.Manifest.model_validate(
            unique_json(read_input(source / "history/manifest.json", CONFIG_LIMIT))
        )
        if not archived or archived != record.files:
            raise ValueError("Wrong release database")
    elif archived or "history/manifest.json" in index.files:
        raise ValueError("Unexpected history")
    return index


def restore(source: Path, destination: Path, digest: str):
    """No connection to Docker here. First up seeds new volumes and checks both paths."""
    recovery._target(source, destination)
    index = inspect(source, digest)
    active = index.active
    c = active.config
    data = {}
    for k in c.listeners:
        raw = read_input(source / "profiles" / (k + ".json"), LIMIT)
        state = State.model_validate(unique_json(raw))
        if (
            state.scope != active.scope(k)
            or sha256(raw).hexdigest() != index.files[f"profiles/{k}.json"]
        ):
            raise ValueError("Wrong profile scope")
        data[k] = raw
    final = destination.parent.resolve(strict=True) / destination.name
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage = private_dir(Path(tmp) / "site")
        cfg = stage / "panicless.json"
        save_file(cfg, encode(c.model_dump()), create=True)
        draft = Site(cfg)
        with draft.lock():
            save_file(draft.data / "running.json", encode(active.model_dump()), create=True)
            watch.store_switch(draft, False)
            copy_control(source, draft.data)
            if active.cycle:
                recovery.recover(source / "history", rollout.storage(draft))
            if (
                _members(source) != index.files
                or recovery._digest(source / "manifest.json") != digest
            ):
                raise ValueError("Input changed")
            for name, expected in index.files.items():
                if name == LEGACY_STATUS or name.startswith(("history/", "profiles/")):
                    continue
                if recovery._digest(draft.data / name) != expected:
                    raise ValueError("Changed recovery file")
            validate_jobs(draft)
            head = verify_binding(draft, active)
            book = watch.read_book(draft)
            book.next_by = 0
            book.last_repair = 0
            save_file(draft.data / "service.json", encode(book.model_dump()))
            if head:
                publish(draft.data / "latest", head)
            profiles.stage(draft, active, data)
        draft.data.rename(stage / ("." + project_name(final / "panicless.json", c)))
        if present(destination):
            raise FileExistsError("Restore refused")
        stage.rename(destination)
    return dict(
        ok=True,
        kind="reinstate",
        project=c.project,
        profiles=len(data),
        files=len(index.files),
        deployment=head["deployment"] if head else None,
        running=False,
    )
