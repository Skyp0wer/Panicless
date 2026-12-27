"""State, schema, volume ownership and interrupted restore checks without Docker."""

import json
import sqlite3
from contextlib import closing
from hashlib import sha256

import pytest
from test_rollout import incoming, runtime
from test_rollout import site as site
from test_updates import PACKAGE, SOURCE

from panicless import history, recovery, workspace
from panicless.stack import jobs, profiles, rollout, vault, watch
from panicless.stack.engine import Engine, receipt
from panicless.stack.settings import SetupError, Site, encode, save_file
from panicless.stream.model import State


def sample(active, ingress):
    return State(scope=active.scope(ingress)).model_dump_json().encode()


@pytest.fixture
def offline(site, monkeypatch):
    def activate(_, active):
        save_file(site.data / "running.json", encode(active.model_dump()))

    def read(_, active, ingress):
        return sample(active, ingress)

    with site.lock():
        activate(None, runtime(site.config))
    monkeypatch.setattr(Engine, "connect", lambda *_a, **_kw: None)
    monkeypatch.setattr(profiles, "transfer", read)
    monkeypatch.setattr(rollout, "activate", activate)
    monkeypatch.setattr(rollout, "report", lambda *_: {"ok": True, "listeners": []})
    return site


@pytest.fixture
def snapshot(offline, tmp_path):
    source = tmp_path / "saved"
    with offline.lock():
        result = vault.capture(offline, source)
    return source, result["sha256"]


def test_restore_committed_history_and_pending_job(offline, tmp_path):
    with offline.lock():
        job = incoming(offline)
        rollout.apply(Engine(offline), receipt(offline), jobs.enqueue(offline, job))
        pending = jobs.enqueue(offline, incoming(offline, "B"))
        save_file(offline.data / "pulse.json", b"ignored")
        save_file(
            offline.data / "service.json",
            watch.RecordBook(at=100, next_by=400, cycles=3, last_repair=80)
            .model_dump_json()
            .encode(),
        )
        archive = tmp_path / "saved"
        copy = vault.capture(offline, archive)

    assert copy["profiles"] == 2 and copy["deployment"] == job.cycle.deployment
    assert not (archive / "pulse.json").exists()
    final = tmp_path / "clone"
    restored = vault.restore(archive, final, copy["sha256"])
    assert not restored["running"]
    clone = Site(final / "panicless.json")
    assert clone.project != offline.project and clone.config == offline.config
    assert not watch.wanted(clone)
    assert rollout.latest(clone) == rollout.latest(offline)
    assert (clone.data / "latest/report.html").exists()
    assert not (clone.data / "pulse.json").exists()
    assert (clone.data / "pending" / pending.name).read_bytes() == pending.read_bytes()
    book = watch.read_book(clone)
    assert book.cycles == 3 and book.next_by == book.last_repair == 0
    assert (clone.data / "restore-pending.json").is_file()
    assert clone.data.stat().st_mode & 0o077 == 0
    with pytest.raises(SetupError), clone.lock():
        vault.capture(clone, tmp_path / "copy-pending")
    with pytest.raises(ValueError):
        vault.restore(archive, final, copy["sha256"])


@pytest.mark.parametrize(
    "kind",
    [
        "unknown",
        "symlink",
        "folder",
        "changed",
        "deleted",
        "foreign",
        "manifest",
        "directory_link",
        "extra",
        "bad_checksum",
    ],
)
def test_damage_refused_before_publish(snapshot, tmp_path, kind):
    folder, checksum = snapshot
    dest = tmp_path / "target"
    web = folder / "profiles/web.json"
    if kind == "unknown":
        (folder / "injected.txt").write_text("extra")
    elif kind == "folder":
        (folder / "unaccounted").mkdir()
    elif kind == "symlink":
        web.unlink()
        web.symlink_to(folder / "profiles/onion.json")
    elif kind == "directory_link":
        (folder / "pending").symlink_to(tmp_path, target_is_directory=True)
    elif kind == "changed":
        web.write_bytes(web.read_bytes() + b" ")
    elif kind == "deleted":
        web.unlink()
    elif kind == "extra":
        (folder / "delivery.json").write_text("{}")
    elif kind == "foreign":
        web.write_bytes((folder / "profiles/onion.json").read_bytes())
        manifest = folder / "manifest.json"
        value = json.loads(manifest.read_bytes())
        value["files"]["profiles/web.json"] = sha256(web.read_bytes()).hexdigest()
        manifest.write_bytes(encode(value))
        checksum = sha256(manifest.read_bytes()).hexdigest()
    elif kind == "manifest":
        (folder / "manifest.json").write_bytes(b"{}")
    else:
        checksum = "0" * 64
    with pytest.raises((ValueError, SetupError)):
        vault.restore(folder, dest, checksum)
    assert not dest.exists()


def test_refuse_subdirectory_and_changed_history(offline, snapshot, tmp_path, monkeypatch):
    folder, digest = snapshot
    with pytest.raises(ValueError):
        vault.restore(folder, folder / "nested", digest)
    with pytest.raises(ValueError), offline.lock():
        vault.capture(offline, offline.data / "nested")

    copy = vault.copy_control

    def changed(source, target):
        copy(source, target)
        (source / "manifest.json").write_bytes(b"{}")

    monkeypatch.setattr(vault, "copy_control", changed)
    with pytest.raises(ValueError):
        vault.restore(folder, tmp_path / "new", digest)
    assert not (tmp_path / "new").exists()


def test_profiles_only_written_when_stopped_and_verified(snapshot, tmp_path, monkeypatch):
    source, digest = snapshot
    dest = tmp_path / "new"
    vault.restore(source, dest, digest)
    clone = Site(dest / "panicless.json")
    active = receipt(clone)
    engine = Engine(clone)
    written = {}
    monkeypatch.setattr(engine, "label", lambda *a: ("b" * 64, "b" * 64))
    monkeypatch.setattr(engine, "invoke", lambda *a, **kw: "running")

    def record(_, d, ingress, *, data):
        assert d == active and data == sample(active, ingress)
        written[ingress] = data
        return data

    monkeypatch.setattr(profiles, "transfer", record)
    with pytest.raises(SetupError):
        profiles.hydrate(engine, active)
    assert not written
    monkeypatch.setattr(engine, "invoke", lambda *a, **kw: "")
    state = clone.data / "restore-profiles/web.json"
    body = state.read_bytes()
    state.write_bytes(body + b" ")
    with pytest.raises(SetupError):
        profiles.hydrate(engine, active)
    assert not written
    state.write_bytes(body)
    pending = clone.data / "restore-pending.json"
    marker = pending.read_bytes()
    pending.unlink()
    with pytest.raises(SetupError):
        profiles.hydrate(engine, active)
    save_file(pending, marker)
    profiles.hydrate(engine, active)
    assert set(written) == {"web", "onion"} and not pending.exists()
    written.clear()
    profiles.hydrate(engine, active)
    assert not written


def test_foreign_volume_or_driver_never_mounted(site, monkeypatch):
    active = runtime(site.config)
    engine = Engine(site)
    calls = []

    def visit(*args, **kw):
        calls.append(args[:2])
        return "local local foreign volume no null"

    monkeypatch.setattr(engine, "run", visit)
    monkeypatch.setattr(engine, "label", lambda *a: ("b" * 64, "b" * 64))
    with pytest.raises(SetupError):
        profiles.transfer(engine, active, "web")
    assert calls == [("volume", "inspect")]


def test_atomic_legacy_schema_change_on_success_only(tmp_path, monkeypatch):
    state = tmp_path / "history"
    path = workspace.filename(state)

    def commit(name):
        return history.check_release(
            project=SOURCE / "project.json", package=PACKAGE, release=SOURCE / name, state=state
        )

    def fail(*args):
        raise ValueError("uncommitted")

    a = commit("A")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA user_version=0")
    with monkeypatch.context() as m, pytest.raises(ValueError, match="uncommitted"):
        m.setattr(history, "_import", fail)
        commit("B")
    with workspace.database(state) as db:
        assert workspace.check_schema(db) == 0
        assert workspace.current(db, 1) == a
    b = commit("B")
    with workspace.database(state) as db:
        assert workspace.check_schema(db) == 1 and workspace.current(db, 1) == b
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA user_version=2")
    raw = path.read_bytes()
    with pytest.raises(ValueError, match="Unsupported"):
        commit("C")
    with pytest.raises(ValueError, match="Unsupported"):
        recovery.backup(state, tmp_path / "future")
    with pytest.raises(ValueError, match="Unsupported"):
        recovery._verify(path)
    assert path.read_bytes() == raw


def test_legacy_snapshot_status_never_becomes_active(snapshot, tmp_path):
    source, _ = snapshot
    status = source / "delivery.json"
    status.write_bytes(b'{"at":1,"result":"unconfirmed"}')
    manifest = source / "manifest.json"
    m = json.loads(manifest.read_bytes())
    m["files"][status.name] = sha256(status.read_bytes()).hexdigest()
    manifest.write_bytes(encode(m))
    output = tmp_path / "fresh"
    vault.restore(source, output, sha256(manifest.read_bytes()).hexdigest())
    restored = Site(output / "panicless.json")
    assert not (restored.data / status.name).exists()
    assert (restored.data / "service.json").is_file()
    assert status.exists()


@pytest.mark.parametrize("missing", [False, True])
def test_pending_profiles_never_trigger_repair_before_first_up(
    snapshot, tmp_path, monkeypatch, missing
):
    folder, digest = snapshot
    target = tmp_path / "restored"
    vault.restore(folder, target, digest)
    clone = Site(target / "panicless.json")
    with clone.lock():
        if missing:
            (clone.data / "restore-pending.json").unlink()
            (clone.data / "desired.json").unlink()
        else:
            watch.store_switch(clone, True)
        monkeypatch.setattr(
            Engine, "connect", lambda *_: pytest.fail("unexpected Docker connection")
        )
        result = watch.tick(clone, repair=True)
        assert "stopped" in result["active"]["service"] and not result["repaired"]
        assert not watch.wanted(clone)
