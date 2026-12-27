"""A restored SQLite history and its local learner resume without new incidents."""

import json
from pathlib import Path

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
