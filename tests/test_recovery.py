"""A restored SQLite history and its local learner resume without new incidents."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from shutil import copytree

import pytest

from panicless import dashboard, observe, recovery
from panicless.decisions import Annotation, annotate
from panicless.history import check_release
from panicless.stream.checkpoint import owner
from panicless.workspace import Grant, database

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
ADMIN = Grant(role="owner", project="myshop", environment="staging")


def install(state):
    return check_release(
        project=SHOP / "project.json",
        package=ROOT / "packages/export-access/package.json",
        release=SHOP / "B",
        state=state,
    )


def test_restored_reports_reviews_and_learning(tmp_path):
    state, archive, fresh = (tmp_path / name for name in ("state", "backup", "restored"))
    report = install(state)
    with database(state, write=True) as db:
        annotate(db, ADMIN, Annotation(episode=1, decision="investigate", reason="permissions"))
    row = b'{"action":"catalog","status":200,"upstream":true,"elapsed_ms":20}'
    assert (
        observe.consume(state, ADMIN, "web", report["deployment"], tmp_path / "out", [row] * 100)
        == 0
    )
    (state / ".env").write_text("private-marker")
    folder = next((state / "traffic").iterdir())
    with owner(folder), pytest.raises(BlockingIOError):
        recovery.backup(state, archive)
    assert not archive.exists()
    assert recovery.backup(state, archive) == 3
    assert not (archive / ".env").exists()
    assert recovery.recover(archive, fresh) == 3
    assert dashboard.snapshot(fresh)["projects"] == dashboard.snapshot(state)["projects"]
    assert install(fresh) == report
    assert observe.summary(fresh, report, "web")["learned"] == 5
    with pytest.raises(ValueError):
        recovery.recover(archive, fresh)


@pytest.mark.parametrize("damage", ["path", "bytes", "link", "missing", "unknown"])
def test_damage_refuses_activation_and_preserves_existing_data(tmp_path, damage):
    state, archive, fresh = (tmp_path / name for name in ("state", "backup", "fresh"))
    reference = install(state)
    recovery.backup(state, archive)
    manifest, file = archive / "manifest.json", archive / "panicless.sqlite3"
    data = json.loads(manifest.read_bytes())
    if damage == "bytes":
        file.write_bytes(b"not a database")
    if damage == "path":
        data["files"]["../something"] = "0" * 64
    if damage == "unknown":
        data["files"][".env"] = "0" * 64
    if damage == "link":
        file.unlink()
        file.symlink_to(state / file.name)
    if damage == "missing":
        file.unlink()
    manifest.write_text(json.dumps(data))
    with pytest.raises((ValueError, OSError)):
        recovery.recover(archive, fresh)
    assert not fresh.exists()
    assert install(state) == reference


def test_new_backups_skip_retired_state(tmp_path):
    state, archive, fresh = (tmp_path / name for name in ("state", "backup", "restored"))
    report = install(state)
    with database(state, write=True) as db:
        db.execute("CREATE TABLE channels(id INTEGER PRIMARY KEY, destination TEXT)")
        db.execute("INSERT INTO channels VALUES (1, 'RETIRED_TEAM')")
    receipts = state / "notifications.sqlite3"
    receipts.write_bytes(b"obsolete")
    assert recovery.backup(state, archive) == 1
    assert not (archive / receipts.name).exists()
    assert b"RETIRED_TEAM" not in (archive / "panicless.sqlite3").read_bytes()
    assert recovery.recover(archive, fresh) == 1
    assert install(fresh) == report
    with database(state) as db:
        assert db.execute("SELECT destination FROM channels").fetchone()[0] == "RETIRED_TEAM"
    assert receipts.read_bytes() == b"obsolete"


def test_old_backup_verifies_obsolete_receipts_without_installing_them(tmp_path):
    state, archive, fresh = (tmp_path / name for name in ("state", "backup", "restored"))
    report = install(state)
    recovery.backup(state, archive)
    extra = archive / "notifications.sqlite3"
    extra.write_bytes(b"receipt")
    manifest = archive / "manifest.json"
    files = json.loads(manifest.read_bytes())
    files["files"][extra.name] = recovery._digest(extra)
    manifest.write_text(json.dumps(files))
    extra.write_bytes(b"changed")
    with pytest.raises(ValueError):
        recovery.recover(archive, fresh)
    assert not fresh.exists()
    extra.write_bytes(b"receipt")
    assert recovery.recover(archive, fresh) == 1
    assert not (fresh / extra.name).exists()
    assert install(fresh) == report


@pytest.mark.parametrize("stage", ["backup", "restore"])
@pytest.mark.parametrize(
    "change",
    [
        "DROP TABLE events",
        "DROP TABLE junit",
        "DELETE FROM events",
        "UPDATE events SET body='{}'",
        "UPDATE events SET body=replace(body, 'build-184', 'build-183')",
        "UPDATE events SET event_id='different' WHERE rowid=1",
        "UPDATE events SET release_id=NULL WHERE rowid=1",
        "UPDATE events SET scope=NULL WHERE rowid=1",
        "UPDATE scopes SET policy='[]'",
        "UPDATE reports SET body=json_remove(body,'$.checks')",
        "UPDATE reports SET body=json_set(body,'$.passed',4)",
        "UPDATE reports SET body=json_set(body,'$.checks[0].status','passed')",
        "UPDATE reports SET body=json_set(body,'$.revision',2),revision=2",
        "INSERT INTO junit VALUES(1,'web','wrong-case','passed')",
        "INSERT INTO junit VALUES(1,'web','without_permission','invalid')",
        "DELETE FROM reports",
        "UPDATE reports SET body='{}'",
        "UPDATE releases SET deployment='different'",
        "UPDATE reports SET revision=revision+1",
        "UPDATE scopes SET environment='unrelated'",
    ],
)
def test_incomplete_history_is_never_published(tmp_path, stage, change):
    """A valid SQLite file and a matching digest alone cannot prove a usable history."""
    state, archive, fresh = (tmp_path / name for name in ("state", "backup", "restored"))
    install(state)
    if stage == "restore":
        recovery.backup(state, archive)
    path = (state if stage == "backup" else archive) / "panicless.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(change)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    if stage == "restore":
        manifest = archive / "manifest.json"
        files = json.loads(manifest.read_bytes())
        files["files"][path.name] = recovery._digest(path)
        manifest.write_text(json.dumps(files))
    before = path.read_bytes()
    with pytest.raises(ValueError):
        if stage == "backup":
            recovery.backup(state, archive)
        else:
            recovery.recover(archive, fresh)
    assert not (archive if stage == "backup" else fresh).exists()
    assert path.read_bytes() == before


def test_recover_valid_unversioned_history_and_read_while_wal_is_open(tmp_path):
    state, archive, fresh = (tmp_path / name for name in ("state", "backup", "restored"))
    report = install(state)
    path = state / "panicless.sqlite3"
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        writer.execute("PRAGMA user_version=0")
        writer.commit()
        assert recovery.backup(state, archive) == 1
        assert recovery.recover(archive, fresh) == 1
        assert writer.execute("PRAGMA user_version").fetchone()[0] == 0
    assert install(fresh) == report


@pytest.mark.parametrize("damage", ["none", "revision_gap", "junit", "decisions", "wrong_scope"])
def test_verify_each_release_with_late_events_junit_and_reused_deployment_names(tmp_path, damage):
    state = tmp_path / "state"
    package = ROOT / "packages/export-access/package.json"
    another = ROOT / "examples/booking"
    before = {}
    for folder, name in [(SHOP, "A"), (SHOP, "B"), (SHOP, "C"), (SHOP, "C-late"), (another, "B")]:
        before[folder] = check_release(
            project=folder / "project.json", package=package, release=folder / name, state=state
        )
    assert before[SHOP]["revision"] == 2
    late = copytree(another / "B", tmp_path / "late")
    (late / "junit-web.xml").write_text(
        '<testsuite><testcase name="booking.export.viewer"/></testsuite>'
    )
    before[another] = check_release(
        project=another / "project.json", package=package, release=late, state=state
    )
    assert before[another]["revision"] == 2
    archive = tmp_path / "archive"
    if damage == "none":
        fresh = tmp_path / "fresh"
        assert recovery.backup(state, archive) == recovery.recover(archive, fresh) == 1
        for folder, version in [(SHOP, SHOP / "C-late"), (another, late)]:
            assert (
                check_release(
                    project=folder / "project.json", package=package, release=version, state=fresh
                )
                == before[folder]
            )
        return
    with database(state, write=True) as db:
        statement = {
            "revision_gap": "DELETE FROM reports WHERE release_id=3 AND revision=1",
            "junit": "DELETE FROM junit",
            "decisions": "DELETE FROM events WHERE release_id=1",
            "wrong_scope": "UPDATE events SET scope=2 WHERE release_id=1",
        }[damage]
        assert db.execute(statement).rowcount > 0
    with pytest.raises(ValueError):
        recovery.backup(state, archive)
    assert not archive.exists()
