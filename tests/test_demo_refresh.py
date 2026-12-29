"""Only an explicit, completed cold start can replace a running in-memory shop."""

from argparse import Namespace

import pytest
from test_installer import runtime
from test_installer import site as site

from panicless.stack import cli, health, revision, watch
from panicless.stack.compose import Deployment
from panicless.stack.engine import Engine, activate, receipt
from panicless.stack.settings import SetupError


@pytest.fixture
def local(site, monkeypatch):
    fresh = runtime(site.config)
    ids = fresh.images | {"app": "d" * 64, "gateway": "b" * 64}
    before = Deployment(config=site.config, builds=ids, images=ids)
    calls, builds = [], []
    lanes = dict.fromkeys(site.config.listeners, "a")

    def relay(_, d, ingress, action, *args):
        if action == "current":
            return lanes[ingress]
        if action == "move":
            assert lanes[ingress] == args[0] and args[0] != args[1]
            lanes[ingress] = args[1]
        else:
            assert action in ("probe", "attach") and args == (d.lane(ingress),)
        return "ok"

    labels = {key[:24]: key for key in (*ids.values(), *fresh.images.values())}

    def label(_, image):
        field = labels[image.rsplit(":", 1)[1]]
        return (field, field)

    def invoke(_, d, *args, **kw):
        if args == ("ps", "--all", "--quiet"):
            calls.append("check-stop")
            return ""
        if args[0] == "rm":
            assert all(lane != d.lane(i) for i, lane in lanes.items())
            assert set(args[3:]) == {d.gateway(i) for i in lanes}
            return ""
        assert args[0] == "up"
        calls.append(d)

    def build(_, key, context, *, offline):
        builds.append((key, offline))
        if key == "app" and offline and watch.wanted(site):
            pytest.fail("A warm update cannot depend on a future application image")
        return fresh.builds[key], fresh.images[key]

    monkeypatch.setattr(Engine, "connect", lambda *_a, **_kw: None)
    monkeypatch.setattr(Engine, "label", label)
    monkeypatch.setattr(Engine, "invoke", invoke)
    monkeypatch.setattr(Engine, "build", build)
    monkeypatch.setattr(Engine, "relay", relay)
    monkeypatch.setattr(Engine, "owned", lambda *_: ("a" * 64, None))
    monkeypatch.setattr(Engine, "ports", lambda *_: {})
    monkeypatch.setattr(
        health,
        "examine",
        lambda _c, i, ports, **_kw: dict(
            ok=True,
            ingress=i,
            ports=ports,
            gateway=True,
            application=True,
            control=True,
            events=None,
            storage=True,
        ),
    )
    monkeypatch.setattr(health, "remember", lambda *_: None)
    with site.lock():
        activate(Engine(site), before)
        watch.store_switch(site, True)
    return before, fresh, calls, builds


@pytest.mark.parametrize("command", ["up", "refresh"])
@pytest.mark.parametrize("offline", [True, False])
def test_refresh_keeps_the_app_through_repeat_and_rollback(site, local, command, offline, capsys):
    before, fresh, calls, builds = local
    args = Namespace(
        command=command,
        config=site.path,
        offline=offline,
        build=not offline,
        rollback=False,
        recover=False,
    )
    result = cli.execute(args)
    warm = receipt(site)
    assert result["ok"] and result["example_update_pending"] and result["change"] == "updated"
    assert warm.images == fresh.images | {"app": before.images["app"]}
    assert warm.builds == fresh.builds | {"app": before.builds["app"]}
    assert (("app", False) in builds) == (not offline)
    assert revision.read(site).previous == before
    assert calls == [before, warm]
    cli.print_result(result)
    text = capsys.readouterr().out
    assert all(word in text for word in ("MyShop", "down", "up", "заказы", "сессии"))
    assert cli.execute(Namespace(command="status", config=site.path))["example_update_pending"]
    with site.lock():
        engine = Engine(site)
        assert revision.run(engine, warm, enabled=True)["change"] == "unchanged"
        assert revision.run(engine, warm, enabled=True, rollback=True)["change"] == "rollback"
    assert receipt(site) == before and calls == [before, warm, before]


def test_only_new_example_is_pending_without_a_gateway_change(site, local):
    before, fresh, calls, _ = local
    warm = fresh.model_copy(
        update={
            "images": fresh.images | {"app": before.images["app"]},
            "builds": fresh.builds | {"app": before.builds["app"]},
        }
    )
    with site.lock():
        engine = Engine(site)
        activate(engine, warm)
        result = revision.run(engine, warm, enabled=True, build=True)
        assert result["change"] == "unchanged" and result["example_update_pending"]
        assert not revision.read(site).previous and calls == [before, warm]
    cli.execute(Namespace(command="up", config=site.path, offline=True))
    assert calls == [before, warm, warm] and receipt(site) == warm


@pytest.mark.parametrize("interrupted", [False, True])
def test_forbid_replacing_app_during_partial_stop_or_reintroducing_legacy_gateways(
    site, local, monkeypatch, interrupted
):
    before, fresh, calls, _ = local
    with site.lock():
        revision.save(site, revision.Journal(previous=before))
        watch.store_switch(site, False)
    args = Namespace(command="up", config=site.path, offline=True)
    if interrupted:

        def running(_, d, *args, **kwargs):
            assert args == ("ps", "--all", "--quiet")
            return "a" * 64

        monkeypatch.setattr(Engine, "invoke", running)
        with pytest.raises(SetupError, match="panicless down"):
            cli.execute(args)
        assert receipt(site) == before and not watch.wanted(site) and calls == [before]
        return
    result = cli.execute(args)
    assert result["ok"] and not result["example_update_pending"]
    assert watch.wanted(site) and receipt(site) == fresh
    assert calls == [before, "check-stop", fresh]
    with site.lock(), pytest.raises(SetupError, match="MyShop"):
        revision.run(Engine(site), fresh, enabled=True, rollback=True)
    assert (
        receipt(site) == fresh
        and calls == [before, "check-stop", fresh]
        and not revision.read(site).pending
    )


@pytest.mark.parametrize("field", ["images", "builds"])
def test_a_direct_switch_cannot_replace_the_shop(site, local, field):
    before, fresh, calls, _ = local
    other = before.model_copy(update={field: getattr(before, field) | {"app": fresh.images["app"]}})
    with site.lock(), pytest.raises(SetupError, match="MyShop"):
        revision.switch(Engine(site), before, other)
    assert calls == [before] and receipt(site) == before and not revision.read(site).pending
