"""Deployment queue, freshness and supervision properties without external services."""

import json
from argparse import Namespace
from pathlib import Path
from shutil import copytree

import pytest

from panicless.stack import cli, demo_checks, jobs, rollout, watch
from panicless.stack.compose import Deployment
from panicless.stack.engine import Engine
from panicless.stack.settings import Listener, Origin, SetupError, Site, initialize

ROOT = Path(__file__).resolve().parents[1]
BOOKING = ROOT / "examples/booking"


@pytest.fixture
def site(tmp_path):
    p = tmp_path / "local.json"
    initialize(
        p,
        project="booking",
        environment="staging",
        origin=Origin(upstream="http://api:9000", network="dedicated"),
        listeners={"web": Listener(), "onion": Listener()},
    )
    return Site(p)


def runtime(config, cycle=None):
    records = {"gateway": "a" * 64, "observer": "b" * 64}
    return Deployment(config=config, images=records, builds=records, cycle=cycle)


def incoming(site, version="A", **extra):
    args = dict(
        project_file=BOOKING / "project.json",
        release=BOOKING / version,
        deployment=None,
        sequence=None,
        build=None,
    )
    return jobs.prepare(site.config, Namespace(**(args | extra)))


def test_archive_revalidates_no_secret_strings(site, tmp_path):
    source = copytree(BOOKING / "A", tmp_path / "batch")
    (source / "junit-web.xml").write_text(
        '<testsuite><testcase name="booking.export.viewer"><system-out>'
        "private-contents</system-out></testcase></testsuite>"
    )
    job = incoming(site, release=source)
    with site.lock():
        path = jobs.enqueue(site, job)
        assert jobs.enqueue(site, job) == path
        assert jobs.read_job(site, path) == job
        assert b"private-contents" not in path.read_bytes()
        assert job.junit["web"] == {"without_permission": "passed"}
        path.write_text(path.read_text().replace("booking.export.viewer", "unknown.test"))
        with pytest.raises(ValueError):
            jobs.read_job(site, path)
        with pytest.raises(SetupError):
            jobs.enqueue(site, job)


def test_reject_foreign_project_and_test_inputs(site, tmp_path):
    with pytest.raises(SetupError):
        incoming(site, project_file=ROOT / "examples/myshop/project.json")
    with pytest.raises(SetupError):
        incoming(site, build="unexpected")
    with pytest.raises(SetupError):
        incoming(site, release=None)
    bad = copytree(BOOKING / "A", tmp_path / "bad")
    p = bad / "release.json"
    p.write_text(p.read_text().replace("build-183", "build-184"))
    with pytest.raises(ValueError):
        incoming(site, release=bad)


def test_release_specific_scopes_and_images(site):
    a = runtime(site.config, incoming(site).cycle)
    b = runtime(site.config, incoming(site, "B").cycle)
    assert a.scope("web") != a.scope("onion") and a.scope("web") != b.scope("web")
    assert a.scope("web") != runtime(site.config).scope("web")
    x, y = [d.spec(site)["services"]["observer-web"] for d in (a, b)]
    assert x["volumes"][1] != y["volumes"][1]
    assert x["image"] == y["image"]


@pytest.mark.parametrize("fail", ["database", "health", "pair"])
def test_failed_rollout_recovers_without_double_commit(site, monkeypatch, fail):
    engine = Engine(site)
    before = runtime(site.config)
    stack = [before]

    def activate(_engine, d):
        stack.append(d)

    def report(_engine, d):
        return {"ok": fail != "health", "listeners": []}

    def problem(*a, **kw):
        raise OSError("full")

    monkeypatch.setattr(rollout, "activate", activate)
    monkeypatch.setattr(rollout, "report", report)
    job = incoming(site)
    with site.lock():
        entry = jobs.enqueue(site, job)
        with monkeypatch.context() as override:
            if fail == "database":
                override.setattr(rollout.history, "import_batch", problem)
            if fail == "pair":
                override.setattr(rollout, "publish", problem)
            with pytest.raises((OSError, SetupError)):
                rollout.apply(engine, before, entry)
        assert entry.exists()
        if fail == "pair":
            assert stack[-1].cycle == job.cycle
            assert rollout.latest(site)["revision"] == 1
        else:
            assert stack[-1] == before and rollout.latest(site) is None
        fail = None
        again = rollout.apply(engine, stack[-1], entry)
        assert again["revision"] == 1 and again["current_input"] and not entry.exists()
        repeated = rollout.apply(engine, stack[-1], jobs.enqueue(site, job))
        assert not repeated["changed"] and repeated["revision"] == 1


def test_rejected_packet_never_executes_or_becomes_proof(site, monkeypatch):
    with site.lock():
        path = jobs.enqueue(site, incoming(site))
        path.write_bytes(b'{"run":"unexpected"}')
        monkeypatch.setattr(watch, "receipt", lambda _: runtime(site.config))
        monkeypatch.setattr(Engine, "connect", lambda *_a, **_kw: None)
        monkeypatch.setattr(watch, "report", lambda *a: {"ok": True, "listeners": []})
        record = watch.tick(site)
        assert not record["ok"] and record["active"]["service"] == ["rejected"]
        assert not path.exists()
        assert (site.data / "rejected" / path.name).is_file()
        assert not watch.tick(site)["ok"]
        with pytest.raises(SetupError):
            watch.status(site, ack="old")
        code = watch.status(site)["review"]
        assert watch.status(site, ack=code)["rejected"] == 0 and watch.tick(site)["ok"]
        assert (site.data / "reviewed" / path.name).is_file()
        assert rollout.latest(site) is None


def test_no_stale_success_and_no_duplicates_on_outage(site, monkeypatch):
    with site.lock():

        def offline(*_a, **_k):
            raise SetupError("unavailable")

        monkeypatch.setattr(watch, "receipt", lambda _: runtime(site.config))
        monkeypatch.setattr(Engine, "connect", offline)
        one = watch.tick(site)
        two = watch.tick(site)
        assert not one["ok"] and not two["ok"] and not two["notices"]
        assert [x["state"] for x in one["notices"]] == ["open"]
        assert watch.status(site)["recent"]
        monkeypatch.setattr(watch.time, "time", lambda: two["at"] + watch.TTL + 1)
        assert not watch.status(site)["recent"]


def test_unknown_health_never_claims_recovery():
    state = watch.RecordBook()
    state.update({"onion": ["events"]}, 1, 30)
    down = state.update({"service": ["unavailable"]}, 2, 30)
    assert all(n.state == "open" for n in down)
    assert state.active["onion"] == ["events"]
    good = state.update({}, 3, 30)
    assert [n.state for n in good] == ["resolved", "resolved"]
    for i in range(160):
        state.update({"web": ["storage"]} if i % 2 else {}, 4 + i, 30)
    assert len(state.history) == 100


@pytest.mark.parametrize("ingress", ["web", "onion"])
def test_failed_transport_never_succeeds(ingress):
    r = dict(
        transport={ingress: dict(status="unavailable", public_tls="not_applicable")},
        violations=0,
        missing=0,
    )
    assert rollout.decision(r) == 2
    r["violations"] = 1
    assert rollout.decision(r) == 1


def test_optional_controls_and_signals_in_job(site, tmp_path):
    source = copytree(BOOKING / "A", tmp_path / "source")
    p = json.loads((BOOKING / "project.json").read_bytes())
    p["policy_id"] = "shop-safety"
    (tmp_path / "project.json").write_text(json.dumps(p))
    (tmp_path / "policy.json").write_bytes(
        (ROOT / "packages/shop-safety/package.json").read_bytes()
    )
    r = json.loads((source / "release.json").read_bytes())
    keys = {k: r[k] for k in ("project", "environment", "deployment", "build")}
    (source / "signals.json").write_text(
        json.dumps(keys | {"profiles": {"web": {"public_tls": True}}})
    )
    job = incoming(site, release=source, project_file=tmp_path / "project.json")
    with site.lock():
        checked = jobs.read_job(site, jobs.enqueue(site, job))
        assert checked.controls.id == "shop-safety"
        assert checked.signals["web"].public_tls


def test_application_cycle_updates_observer_only_on_a_stable_listener(site):
    old = runtime(site.config)
    ids = {**old.images, "relay": "c" * 64}
    before = old.model_copy(update={"images": ids, "builds": ids})
    cycle = incoming(site).cycle
    after = before.model_copy(update={"cycle": cycle})
    left, right = before.spec(site), after.spec(site)
    changed = {s for s, spec in left["services"].items() if right["services"][s] != spec}
    assert changed == {"observer-onion", "observer-web"}
    for ingress in site.config.listeners:
        assert before.scope(ingress) != after.scope(ingress)
        for lane in ("a", "b"):
            slot = f"slot-{lane}-{ingress}"
            assert left["volumes"][slot]["labels"]["io.panicless.instance"] == site.config.instance


def test_purge_uses_exact_own_volume_names(site, monkeypatch):
    engine = Engine(site)
    valid = site.project + "_profile-" + "a" * 20
    invalid = site.project + "-other_profile-" + "a" * 20
    slot = site.project + "_slot-b-onion"
    calls = []

    def invoke(*args):
        calls.append(args)
        return "\n".join(
            [valid, invalid, "other_unrelated", slot, slot + "-other", site.project + "_slot-c-web"]
        )

    monkeypatch.setattr(engine, "run", invoke)
    engine.purge_profiles()
    assert calls[1:] == [("volume", "rm", valid), ("volume", "rm", slot)]
    assert "label=com.docker.compose.project=" + site.project in calls[0]
    assert "label=io.panicless.instance=" + site.config.instance in calls[0]


def test_journal_without_external_delivery(site, monkeypatch):
    import socket

    def stop(*args, **kwargs):
        pytest.fail("Unexpected external dispatch")

    active = [runtime(site.config)]

    def healthy(*args):
        return {"ok": True, "listeners": []}

    monkeypatch.setattr(socket, "getaddrinfo", stop)
    for name in ("connect", "connect_ex", "sendto", "sendall"):
        monkeypatch.setattr(socket.socket, name, stop)
    monkeypatch.setenv("PANICLESS_TELEGRAM_BOT_TOKEN", "1:unused")
    monkeypatch.setattr(watch, "receipt", lambda _: active[-1])
    monkeypatch.setattr(Engine, "connect", lambda *_a, **_kw: None)
    monkeypatch.setattr(rollout, "activate", lambda _, deployed: active.append(deployed))
    monkeypatch.setattr(watch, "report", healthy)
    monkeypatch.setattr(rollout, "report", healthy)
    with site.lock():
        (site.data / "delivery.json").write_text("legacy-private-marker")
        watch.store_switch(site, False)
        jobs.enqueue(site, incoming(site, "B"))
        stopped = watch.tick(site)
        assert not stopped["ok"] and "stopped" in stopped["active"]["service"]
        assert stopped["pending"] == 1 and stopped["processed"] == 0
        watch.store_switch(site, True)
        result = watch.tick(site)
        assert result["processed"] == 1 and result["pending"] == 0
        assert result["deployment"] == "release-184" and "roles" in result["active"]["service"]
        assert any(n["flag"] == "roles" and n["state"] == "open" for n in result["notices"])
        assert (site.data / "latest/report.html").is_file()
        assert "delivery" not in stopped and "delivery" not in result
        assert not watch.tick(site)["notices"]
        assert "legacy-private-marker" not in (site.data / "service.json").read_text()
        assert (site.data / "delivery.json").read_text() == "legacy-private-marker"
        assert not list(site.data.rglob("notifications.sqlite3"))


@pytest.mark.parametrize("queued", [False, True])
def test_unconfirmed_demo_retries_same_valid_job_after_rollback(tmp_path, monkeypatch, queued):
    path = tmp_path / "shop.json"
    initialize(
        path,
        project="myshop",
        environment="lab",
        origin=Origin(upstream="http://app:8000", example="myshop"),
        listeners={"web": Listener()},
    )
    site = Site(path)
    digests = {"gateway": "a" * 64, "observer": "b" * 64, "app": "c" * 64}
    before = Deployment(config=site.config, images=digests, builds=digests)
    stack = [before]
    args = Namespace(
        command="deploy",
        config=path,
        queue=queued,
        sequence=2,
        deployment="d2",
        build="C",
        project_file=None,
        release=None,
    )
    pending = site.data / "pending" / jobs.prepare(site.config, args).name()
    listener = dict(
        ingress="web",
        ports={"gateway": 30100, "observer": 30200},
        ok=True,
        gateway=True,
        application=True,
        control=True,
        events=True,
        storage=True,
    )

    def healthy(*_):
        return {"ok": True, "listeners": [listener]}

    def unavailable(*_):
        raise ValueError("Unconfirmed application response")

    def valid(*args):
        return ("deny", "a" * 32) if args[-1] == "viewer" else ("allow", "b" * 32)

    monkeypatch.setattr(Engine, "connect", lambda *a, **k: None)
    for module in (cli, watch):
        monkeypatch.setattr(module, "receipt", lambda _: stack[-1])
    for module in (watch, rollout):
        monkeypatch.setattr(module, "report", healthy)
    monkeypatch.setattr(rollout, "activate", lambda engine, d: stack.append(d))
    monkeypatch.setattr(demo_checks, "check", unavailable)
    if queued:
        assert cli.execute(args)["kind"] == "queued"
        with site.lock():
            fail = watch.tick(site)
            assert fail["active"]["service"] == ["pending", "unavailable"]
            assert fail["pending"] == 1 and not fail["processed"]
    else:
        with pytest.raises(SetupError, match="MyShop"):
            cli.execute(args)
    assert stack[-1] == before and stack[-2].cycle is not None
    assert pending.is_file() and not watch.rejected(site)
    assert rollout.latest(site) is None
    assert not list((site.data / "receipts").iterdir())

    monkeypatch.setattr(demo_checks, "check", valid)
    with site.lock():
        completed = watch.tick(site)
        assert completed["ok"] and completed["processed"] == 1 and not pending.exists()
        assert rollout.latest(site)["revision"] == 1
        assert watch.tick(site)["processed"] == 0
        assert len(list((site.data / "receipts").iterdir())) == 1


def test_watch_preserves_order_and_backlog_when_limited(site, monkeypatch):
    stack = runtime(site.config)
    monkeypatch.setattr(Engine, "connect", lambda *_: None)
    monkeypatch.setattr(watch, "receipt", lambda _: stack)
    monkeypatch.setattr(watch, "report", lambda *a: {"ok": True, "listeners": []})
    seen = []

    def done(engine, active, item):
        seen.append(item.name)
        item.rename(site.data / item.name)

    monkeypatch.setattr(watch, "apply", done)
    with site.lock():
        pending = site.data / "pending"
        pending.mkdir(mode=0o700)
        for i in reversed(range(12)):
            (pending / f"{i:019d}-{'a' * 64}.json").touch()
        expected = sorted(p.name for p in pending.iterdir())
        first = watch.tick(site)
        assert seen == expected[:8] and first["pending"] == 4 and first["processed"] == 8
        assert first["active"]["service"] == ["pending"]
        second = watch.tick(site)
        assert seen == expected and not second["pending"] and second["processed"] == 4
        assert second["ok"]
