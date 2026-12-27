"""Transactional imports. One stable binding per project and environment."""

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import get_args

from .activity import Window, analyze, read_activity
from .advisor import SCHEMA as ADVISOR_SCHEMA
from .controls import evaluate, merge_signals, read_signals
from .core import Batch, Policy, event_matches, load_policy, read_batch, summarize
from .decisions import SCHEMA as DECISIONS_SCHEMA
from .inputs import unique_json
from .junit import Outcome
from .models import Event, Profile, Release
from .updates import SCHEMA as UPDATE_SCHEMA
from .updates import for_import
from .waf import merge_waf, read_waf
from .workspace import VERSION, check_schema, filename

_SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS scopes (
    id INTEGER PRIMARY KEY, project TEXT, environment TEXT, policy TEXT NOT NULL,
    UNIQUE(project, environment)
);
CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY, scope INTEGER REFERENCES scopes(id),
    sequence INTEGER, deployment TEXT, build TEXT,
    UNIQUE(scope, sequence), UNIQUE(scope, deployment)
);
CREATE TABLE IF NOT EXISTS events (
    release_id INTEGER REFERENCES releases(id), scope INTEGER REFERENCES scopes(id),
    ingress TEXT, case_id TEXT, event_id TEXT, body TEXT NOT NULL,
    PRIMARY KEY(release_id, ingress, case_id), UNIQUE(scope, ingress, event_id)
);
CREATE TABLE IF NOT EXISTS junit (
    release_id INTEGER REFERENCES releases(id), ingress TEXT, case_id TEXT, outcome TEXT,
    PRIMARY KEY(release_id, ingress, case_id)
);
CREATE TABLE IF NOT EXISTS business_receipts (
    scope INTEGER REFERENCES scopes(id), op TEXT, release_id INTEGER REFERENCES releases(id),
    PRIMARY KEY (scope, op)
);
CREATE TABLE IF NOT EXISTS reports (
    release_id INTEGER REFERENCES releases(id), revision INTEGER, body TEXT NOT NULL,
    PRIMARY KEY(release_id, revision)
);
CREATE TABLE IF NOT EXISTS episodes (
    id INTEGER PRIMARY KEY, scope INTEGER REFERENCES scopes(id),
    ingress TEXT, case_id TEXT, test_id TEXT, opened_in TEXT, closed_in TEXT,
    previous_id INTEGER REFERENCES episodes(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS active_episode ON episodes(scope, ingress, case_id)
    WHERE closed_in IS NULL;
"""


def _scope(db: sqlite3.Connection, policy: Policy) -> int:
    project = policy.project
    key = project.project, project.environment
    config = json.dumps(
        [project.model_dump(exclude_defaults=True), policy.package.model_dump()], sort_keys=True
    )
    row = db.execute(
        "SELECT id, policy FROM scopes WHERE project=? AND environment=?", key
    ).fetchone()
    if row:
        if row["policy"] != config:
            raise ValueError("Изменение пакета или привязки требует отдельной истории")
        return row["id"]
    return db.execute(
        "INSERT INTO scopes(project,environment,policy) VALUES (?,?,?)", (*key, config)
    ).lastrowid


def _release(db: sqlite3.Connection, scope: int, release: Release) -> int:
    row = db.execute(
        "SELECT * FROM releases WHERE scope=? AND deployment=?", (scope, release.deployment)
    ).fetchone()
    if row:
        if row["sequence"] != release.sequence or row["build"] != release.build:
            raise ValueError("Развёртывание уже зарегистрировано с другими параметрами")
        return row["id"]
    return db.execute(
        "INSERT INTO releases(scope,sequence,deployment,build) VALUES (?,?,?,?)",
        (scope, release.sequence, release.deployment, release.build),
    ).lastrowid


def stored_batch(db, scope: int, rid: int, release: Release, policy: Policy) -> Batch:
    """Read the same event identities for live merges and for snapshot verification."""
    batch = Batch(release, {}, {})
    for row in db.execute("SELECT * FROM events WHERE release_id=?", (rid,)):
        raw = row["body"]
        if not isinstance(raw, str):
            raise ValueError("Invalid stored event")
        unique_json(raw)
        event = Event.model_validate_json(raw)
        slot = row["ingress"], row["case_id"]
        if (
            row["scope"] != scope
            or row["event_id"] != event.id
            or slot != (event.data.ingress, event.data.case)
            or not event_matches(event, policy, release)
            or slot in batch.events
        ):
            raise ValueError("Stored event is inconsistent with its release")
        batch.events[slot] = event
    for row in db.execute("SELECT * FROM junit WHERE release_id=?", (rid,)):
        slot = row["ingress"], row["case_id"]
        if (
            slot not in policy.expected
            or row["outcome"] not in get_args(Outcome.__value__)
            or slot in batch.junit
        ):
            raise ValueError("Invalid stored test outcome")
        batch.junit[slot] = row["outcome"]
    return batch


def _merge(db: sqlite3.Connection, scope: int, rid: int, batch: Batch, policy: Policy) -> bool:
    """Add missing slots only. A changed event is a conflict, never an update."""
    previous = stored_batch(db, scope, rid, batch.release, policy)
    stored, outcomes = previous.events, previous.junit
    before = db.total_changes
    for slot, event in batch.events.items():
        if slot not in stored:
            db.execute(
                "INSERT INTO events VALUES (?,?,?,?,?,?)",
                (rid, scope, *slot, event.id, event.model_dump_json()),
            )
        elif event != stored[slot]:
            raise ValueError("Событие противоречит сохранённому результату")
    for slot, outcome in batch.junit.items():
        if slot not in outcomes:
            db.execute("INSERT INTO junit VALUES (?,?,?,?)", (rid, *slot, outcome))
        elif outcome != outcomes[slot]:
            raise ValueError("Противоречащие результаты JUnit")
    batch.events.update(stored)
    batch.junit.update(outcomes)
    return db.total_changes != before


def _episodes(
    db: sqlite3.Connection, scope: int, release: Release, checks: list[dict], known_build: bool
) -> list[dict]:
    # Re-evaluate the current release if late JUnit evidence invalidates a closure.
    db.execute(
        "UPDATE episodes SET closed_in=NULL WHERE scope=? AND closed_in=?",
        (scope, release.deployment),
    )
    incomplete = {row["ingress"] for row in checks if row["status"] != "passed"}
    for row in checks:
        slot = scope, row["ingress"], row["case"]
        if row["status"] == "violation":
            last = db.execute(
                """SELECT id, closed_in FROM episodes
                   WHERE scope=? AND ingress=? AND case_id=? ORDER BY id DESC LIMIT 1""",
                slot,
            ).fetchone()
            if not last or last["closed_in"] is not None:
                db.execute(
                    """INSERT INTO episodes(scope,ingress,case_id,test_id,opened_in,previous_id)
                       VALUES (?,?,?,?,?,?)""",
                    (*slot, row["test_id"], release.deployment, last["id"] if last else None),
                )
        elif row["ingress"] not in incomplete and not known_build:
            db.execute(
                """UPDATE episodes SET closed_in=?
                   WHERE scope=? AND ingress=? AND case_id=? AND closed_in IS NULL""",
                (release.deployment, *slot),
            )
    return [
        dict(row)
        for row in db.execute(
            """SELECT id, ingress, case_id AS "case", test_id, opened_in, closed_in, previous_id
               FROM episodes WHERE scope=? ORDER BY id""",
            (scope,),
        )
    ]


def _latest(db: sqlite3.Connection, scope: int, before: int | None = None) -> dict | None:
    row = db.execute(
        """SELECT body FROM releases r JOIN reports ON reports.release_id=r.id
           WHERE r.scope=? AND (? IS NULL OR r.sequence<?)
           ORDER BY r.sequence DESC, revision DESC LIMIT 1""",
        (scope, before, before),
    ).fetchone()
    return json.loads(row["body"]) if row else None


def _transport(policy: Policy, release: Release, saved: dict) -> dict:
    """Transport comes from the test harness, never inferred from role outcomes."""
    previous = saved.get("transport", {})
    out = {}
    for profile in policy.project.profiles:
        old = previous.get(profile, {}).get("route", "unknown")
        route = release.transport.get(profile, old)
        if old != "unknown" and old != route:
            raise ValueError("Изменение маршрута сохранённого выпуска")
        status = {
            "unknown": "insufficient_data",
            "simulation": "simulated",
            "unavailable": "unavailable",
        }.get(route, "passed")
        out[profile] = {
            "route": route,
            "status": status,
            "public_tls": "insufficient_data"
            if profile == "web" and policy.project.public_tls_required
            else "not_applicable",
        }
    return out


def _record_controls(db: sqlite3.Connection, scope: int, rid: int, waf: dict) -> None:
    """Bind each one-use operation to a release inside the same import transaction."""

    def insert(owner: int, release_id: int, evidence: dict) -> None:
        db.executemany(
            "INSERT INTO waf_controls(scope, release_id, operation_id) VALUES (?, ?, ?)",
            (
                (owner, release_id, c["id"])
                for series in evidence.values()
                for c in series["controls"]
            ),
        )

    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='waf_controls'").fetchone():
        # Older installations have additive WAF evidence only in the report JSON.
        db.execute("""CREATE TABLE waf_controls (
            scope INTEGER REFERENCES scopes(id), release_id INTEGER REFERENCES releases(id),
            operation_id TEXT NOT NULL, PRIMARY KEY(scope, operation_id)
        )""")
        for row in db.execute(
            """SELECT r.scope, r.id, p.body FROM releases r JOIN reports p ON p.release_id=r.id
               WHERE p.revision=(SELECT max(revision) FROM reports WHERE release_id=r.id)"""
        ):
            insert(row["scope"], row["id"], merge_waf(json.loads(row["body"]), {}))
    insert(scope, rid, waf)


def _activity(
    db: sqlite3.Connection,
    scope: int,
    rid: int,
    saved: dict,
    incoming: dict[Profile, Window],
) -> dict[Profile, Window]:
    windows = {k: Window.model_validate(v["window"]) for k, v in saved.items()}
    for ingress, window in incoming.items():
        if ingress in windows:
            if window != windows[ingress]:
                raise ValueError("Изменение сохранённых наблюдений")
            continue
        for check in window.checks.values():
            try:
                db.execute("INSERT INTO business_receipts VALUES (?,?,?)", (scope, check.id, rid))
            except sqlite3.IntegrityError as error:
                raise ValueError("Повтор подтверждения бизнес-проверки") from error
        windows[ingress] = window
    return windows


def _reference(db: sqlite3.Connection, scope: int, report: dict, window: Window) -> dict | None:
    row = db.execute(
        """SELECT body FROM releases r JOIN reports ON reports.release_id=r.id
           WHERE r.scope=? AND r.deployment=? AND r.sequence<?
           ORDER BY revision DESC LIMIT 1""",
        (scope, window.baseline, report["sequence"]),
    ).fetchone()
    return json.loads(row["body"]) if row else None


def _import(
    db: sqlite3.Connection, policy: Policy, batch: Batch, waf: dict, activity: dict, signals: dict
) -> dict:
    release = batch.release
    scope = _scope(db, policy)
    rid = _release(db, scope, release)
    snapshot = db.execute(
        "SELECT revision, body FROM reports WHERE release_id=? ORDER BY revision DESC LIMIT 1",
        (rid,),
    ).fetchone()
    saved = json.loads(snapshot["body"]) if snapshot else {}
    controls = policy.controls
    prior_controls = saved.get("controls", {})
    previous_samples = prior_controls.get("samples", {})
    samples = merge_signals(previous_samples, signals)
    if controls:
        controls = for_import(db, scope, controls, prior_controls)
    previous_activity = saved.get("activity", {})
    windows = _activity(db, scope, rid, previous_activity, activity)
    stored_waf = merge_waf(saved, {})
    waf = merge_waf(saved, waf)
    if new := {k: v for k, v in waf.items() if k not in stored_waf}:
        _record_controls(db, scope, rid, new)
    transport = _transport(policy, release, saved)
    if policy.project.public_tls_required and "web" in samples:
        value = samples["web"]["public_tls"]
        if value is not None:
            transport["web"]["public_tls"] = "passed" if value else "violation"
    head = _latest(db, scope)
    historical = head is not None and release.sequence < head["sequence"]
    changed = _merge(db, scope, rid, batch, policy)
    if snapshot and not changed:
        if (
            samples == previous_samples
            and waf == stored_waf
            and (transport == saved.get("transport") or not release.transport)
            and windows.keys() == previous_activity.keys()
        ):
            return head
        # A supplemental revision must not re-evaluate application checks or episodes.
        report = saved
    else:
        report = _app_report(db, scope, policy, batch, saved, historical)
    report["revision"] = snapshot["revision"] + 1 if snapshot else 1
    report["transport"] = transport
    if windows:
        report["activity"] = {
            ingress: analyze(window, ingress, report, _reference(db, scope, report, window))
            for ingress, window in windows.items()
        }
    report["waf"] = "insufficient_data"
    if waf:
        report["waf"] = "verified" if len(waf) == len(release.profiles) else "partial"
        report["waf_by_ingress"] = waf
        # The original single-ingress field remains available for single observations.
        report.pop("waf_evidence", None)
        if len(waf) == 1:
            report["waf_evidence"] = next(iter(waf.values()))
    if controls:
        report["controls"] = evaluate(controls, report, samples)
    db.execute("INSERT INTO reports VALUES (?,?,?)", (rid, report["revision"], json.dumps(report)))
    return head if historical else report


def _app_report(
    db: sqlite3.Connection, scope: int, policy: Policy, batch: Batch, saved: dict, historical: bool
) -> dict:
    release = batch.release
    previous = _latest(db, scope, release.sequence)
    checks = batch.checks(policy)
    report = summarize(policy, release, checks, previous)
    report["sequence"] = release.sequence
    report["checks"] = checks
    prior_build = db.execute(
        """SELECT deployment FROM releases WHERE scope=? AND build=? AND sequence<?
           ORDER BY sequence DESC LIMIT 1""",
        (scope, release.build, release.sequence),
    ).fetchone()
    report["rollback_to"] = (
        prior_build["deployment"]
        if prior_build and release.build != report["previous_build"]
        else None
    )
    if historical:
        # Keep the original episode snapshot. A late release cannot rewrite the present.
        report["episodes"] = saved.get("episodes", [])
        closed_here = {
            episode["ingress"]
            for episode in report["episodes"]
            if episode["closed_in"] == release.deployment
        }
        if any(c["ingress"] in closed_here and c["status"] != "passed" for c in checks):
            raise ValueError("Поздние данные противоречат зафиксированному исправлению")
    else:
        report["episodes"] = _episodes(db, scope, release, checks, prior_build is not None)
    return report


@dataclass(frozen=True)
class ImportResult:
    report: dict
    current_input: bool


def check_release(*, project: Path, package: Path, release: Path, state: Path) -> dict:
    """Import one directory atomically and return the most recent deployment's report."""
    return import_batch(project=project, package=package, release=release, state=state).report


def import_batch(*, project: Path, package: Path, release: Path, state: Path) -> ImportResult:
    """Track stale CI inputs independently of the merged report."""
    policy = load_policy(project, package)
    batch = read_batch(release, policy)
    waf = read_waf(release, batch.release)
    activity = read_activity(release, batch.release)
    signals = read_signals(release, batch.release, policy.controls)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(filename(state))) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA foreign_keys = ON")
        check_schema(db)
        db.executescript(
            "BEGIN IMMEDIATE;\n" + _SCHEMA + UPDATE_SCHEMA + DECISIONS_SCHEMA + ADVISOR_SCHEMA
        )
        if check_schema(db) == 0:
            db.execute(f"PRAGMA user_version={VERSION}")
        try:
            report = _import(db, policy, batch, waf, activity, signals)
            current = batch.release.deployment == report["deployment"]
            return ImportResult(report, current)
        except sqlite3.IntegrityError:
            raise ValueError("Конфликт идентификаторов выпуска или события") from None
