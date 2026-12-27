"""A failed image update must not make a release, a policy or a green badge."""

from argparse import Namespace

import pytest
from test_rollout import incoming, runtime
from test_rollout import site as site

from panicless.stack import cli, revision, watch
from panicless.stack.engine import Engine, activate, receipt
from panicless.stack.mode import Policy
from panicless.stack.settings import SetupError


@pytest.fixture
def stack(site, monkeypatch):
    before = runtime(site.config)
    ids = before.images | {"observer": "c" * 64}
    next_one = before.model_copy(update={"images": ids, "builds": ids})
    engine = Engine(site)
    calls = []

    def label(_, image):
        field = image.rsplit(":", 1)[1]
        return (field[0] * 64,) * 2

    def invoke(_, d, *args, **kw):
        assert args[0] == "up" and "--no-build" in args
        calls.append(d)

    def report(_, d, **kw):
        return dict(ok=True, kind="doctor", listeners=[], project=site.config.project)

    monkeypatch.setattr(Engine, "connect", lambda *_: None)
    monkeypatch.setattr(Engine, "label", label)
    monkeypatch.setattr(Engine, "invoke", invoke)
    monkeypatch.setattr(Engine, "prepare", lambda _, **kw: next_one)
    monkeypatch.setattr(revision, "report", report)
    with site.lock():
        activate(engine, before)
    return engine, before, next_one, calls


def test_up_and_noop_refresh_use_same_safe_path(site, stack):
    engine, before, target, calls = stack
    args = Namespace(command="up", config=site.path, offline=True)
    assert cli.execute(args)["change"] == "updated"
    assert receipt(site) == target
    result = revision.run(engine, target, enabled=True)
    assert result["change"] == "unchanged" and result["ok"]
    assert calls == [before, target]
    assert revision.read(site).previous == before


def test_rollback_only_reverts_images(site, stack):
    engine, before, target, calls = stack
    with site.lock():
        with pytest.raises(SetupError):
            revision.run(engine, before, enabled=True, rollback=True)
        revision.run(engine, before, enabled=True)
        live = target.model_copy(
            update={"policies": {"web": Policy(mode="learn")}, "cycle": incoming(site).cycle}
        )
        activate(engine, live)
        result = revision.run(engine, live, enabled=True, rollback=True)
        previous = receipt(site)
        assert result["change"] == "rollback" and calls[-1] == previous
        assert previous.images == before.images and previous.cycle == live.cycle
        assert previous.policies == live.policies
        assert revision.read(site).previous == live


@pytest.mark.parametrize("reason", ["invoke", "health", "exception", "journal"])
def test_failed_transition_keeps_verified_previous(site, stack, monkeypatch, reason):
    engine, before, target, calls = stack
    original_invoke = engine.invoke
    original_save = revision.save

    def invoke(d, *args, **kw):
        if reason == "invoke" and d == target:
            raise SetupError("Compose unavailable")
        original_invoke(d, *args, **kw)

    def report(_, d):
        if reason == "exception" and d == target:
            raise OSError("Unreachable")
        return {"ok": d != target or reason != "health"}

    def save(local, journal):
        if reason == "journal" and journal.previous == before and not journal.pending:
            raise OSError("disk full")
        original_save(local, journal)

    monkeypatch.setattr(engine, "invoke", invoke)
    monkeypatch.setattr(revision, "report", report)
    monkeypatch.setattr(revision, "save", save)
    with site.lock():
        with pytest.raises(SetupError, match="работают"):
            revision.run(engine, before, enabled=True)
        assert receipt(site) == before and calls[-1] == before and not revision.read(site).pending


@pytest.mark.parametrize("enabled", [False, True])
def test_interrupt_keeps_barrier_until_recovery(site, stack, monkeypatch, enabled):
    engine, before, target, calls = stack

    def stop(*args):
        raise KeyboardInterrupt

    with site.lock():
        with monkeypatch.context() as m, pytest.raises(KeyboardInterrupt):
            m.setattr(revision, "report", stop)
            revision.run(engine, before, enabled=True)
        assert receipt(site) == target and revision.read(site).pending.after == target
        assert "unavailable" in watch.tick(site, repair=True)["active"]["service"]
        assert calls == [before, target]
    for action in ("deploy", "up", "mode", "snapshot", "doctor", "insights", "status"):
        with pytest.raises(SetupError, match="--recover"):
            cli.execute(Namespace(command=action, config=site.path))
    with site.lock():
        with pytest.raises(SetupError, match="--recover"):
            revision.run(engine, target, enabled=True)
        watch.store_switch(site, enabled)
        result = revision.run(engine, target, enabled=enabled, recover=True)
        assert result["change"] == ("recovered" if enabled else "stopped")
        assert receipt(site) == before and not revision.read(site).pending
        assert len(calls) == (3 if enabled else 2) and watch.wanted(site) == enabled
        with pytest.raises(SetupError):
            revision.run(engine, before, enabled=enabled, recover=True)


def test_failed_recovery_does_not_remove_journal(site, stack, monkeypatch):
    engine, before, _, _ = stack
    with site.lock():
        monkeypatch.setattr(revision, "report", lambda *_: {"ok": False})
        with pytest.raises(SetupError, match="--recover"):
            revision.run(engine, before, enabled=True)
        with pytest.raises(SetupError, match="--recover"):
            revision.run(engine, before, enabled=True, recover=True)
        assert revision.read(site).pending.before == before


def test_no_change_if_images_missing_or_wrong_config(site, stack, monkeypatch):
    engine, before, target, calls = stack
    foreign = target.model_copy(
        update={"config": site.config.model_copy(update={"project": "wrong"})}
    )
    with site.lock():
        with pytest.raises(SetupError):
            revision.switch(engine, before, foreign)
        with pytest.raises(SetupError):
            revision.run(engine, before, enabled=False)
        monkeypatch.setattr(engine, "label", lambda *a: ("", ""))
        with pytest.raises(SetupError):
            revision.run(engine, before, enabled=True)
        assert calls == [before] and receipt(site) == before and not revision.read(site).pending
