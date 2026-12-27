"""Commit health, runtime scope and application evidence without cross-release learning."""

import os
import sqlite3
from http.client import HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory

from .. import history
from ..controls import coverage
from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..output import publish
from ..workspace import current, database, filename
from .demo_checks import run_demo
from .engine import Engine, activate
from .health import report
from .jobs import PACKAGE, Job, read_job
from .settings import SetupError, Site, fingerprint, private_dir, save_file


def storage(site: Site):
    return site.data / "history"


def latest(site: Site):
    path = storage(site)
    if not present(filename(path)):
        return None
    with database(path) as db:
        match = db.execute(
            "SELECT id FROM scopes WHERE project=? AND environment=?",
            (site.config.project, site.config.environment),
        ).fetchone()
        if match is None:
            return None
        return current(db, match["id"])


def matches(r, cycle):
    if cycle is None:
        return r is None
    return bool(
        r
        and r["deployment"] == cycle.deployment
        and r["build"] == cycle.build
        and r["sequence"] == cycle.sequence
    )


def decision(r):
    return coverage(r)


def record_demo(engine, running, job, health):
    if not job.demo:
        return job
    # A replay must reuse exactly the same observations, IDs, timestamps and attempt.
    directory = private_dir(engine.site.data / "receipts")
    file = directory / (fingerprint(job.cycle.model_dump()) + ".json")
    if present(file):
        raw = read_input(file, CONFIG_LIMIT)
        unique_json(raw)
        saved = Job.model_validate_json(raw)
        if saved.model_copy(update={"events": []}) != job:
            raise ValueError("Wrong receipt")
        return saved
    try:
        checked = run_demo(engine, running, job, health)
    except ValueError as exc:
        # The packet has already passed validation. A missing runtime confirmation
        # must roll the deployment back without quarantining its valid job.
        raise SetupError("MyShop не подтвердил проверку. Задание осталось в очереди.") from exc
    save_file(file, checked.model_dump_json().encode(), create=True)
    return checked


def validate_position(site, previous, job):
    head = latest(site)
    if previous.cycle and previous.cycle.binding != job.cycle.binding:
        raise ValueError("Owner changed the policy binding")
    if head is None:
        return True
    if not matches(head, previous.cycle) and job.cycle != previous.cycle:
        raise SetupError("Незавершённое переключение. Сначала повторите последний выпуск.")
    if job.release.sequence == head["sequence"] and not matches(head, job.cycle):
        raise ValueError("Conflicting current release")
    if job.release.deployment == head["deployment"] and not matches(head, job.cycle):
        raise ValueError("Unexpected deployment identity")
    if job.release.sequence > head["sequence"]:
        return True
    if job.release.sequence < head["sequence"] and job.demo:
        # Never run the current demo for an earlier deployment.
        file = site.data / "receipts" / (fingerprint(job.cycle.model_dump()) + ".json")
        if not present(file):
            raise ValueError("Historical demo has no recorded evidence")
    return False


def apply(engine: Engine, previous, queued: Path):
    site = engine.site
    if previous.config != site.config:
        raise SetupError("Сначала примените настройки через up.")
    job = read_job(site, queued)
    newer = validate_position(site, previous, job)
    running = previous.model_copy(update={"cycle": job.cycle}) if newer else previous
    changed = running != previous
    if changed:
        activate(engine, running)
    try:
        health = report(engine, running)
        if not health["ok"]:
            raise SetupError("Проверка входов не завершена. Исправьте причину и повторите deploy.")
        batch = record_demo(engine, running, job, health)
        with TemporaryDirectory(dir=site.data) as directory:
            tmp = Path(directory)
            batch.write(tmp)
            result = history.import_batch(
                project=tmp / "project.json", package=PACKAGE, release=tmp, state=storage(site)
            )
    except (ValueError, OSError, SetupError, sqlite3.Error, HTTPException):
        if changed:
            activate(engine, previous)
        raise
    r = result.report
    if not matches(r, running.cycle):
        raise SetupError("Текущая история расходится с активным выпуском.")
    # SQLite is authoritative. On a publication error the queue is retained. The next
    # tick can reproduce the pair without creating another incident or a second test.
    publish(site.data / "latest", r)
    saved = private_dir(site.data / "processed") / queued.name
    os.replace(queued, saved)
    status = decision(r)
    return dict(
        ok=status == 0 and result.current_input,
        kind="deploy",
        project=r["project"],
        deployment=r["deployment"],
        build=r["build"],
        revision=r["revision"],
        sequence=r["sequence"],
        rollback_to=r["rollback_to"],
        current_input=result.current_input,
        changed=changed,
        roles_passed=r["passed"],
        violations=r["violations"],
        missing=r["missing"],
        gate=status if result.current_input else 2,
        listeners=health["listeners"],
        report=str(site.data / "latest/report.html"),
    )
