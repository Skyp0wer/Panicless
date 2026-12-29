"""Two listener slots, partial moves and owner-only recovery."""

import json

import pytest
from test_installer import runtime
from test_installer import site as site

from panicless.stack import discovery, revision, rolling, watch
from panicless.stack.engine import Engine, IngressBusy, activate, receipt
from panicless.stack.mode import Policy
from panicless.stack.settings import SetupError


@pytest.fixture
def pair(site, monkeypatch):
    old = runtime(site.config)
    ids = old.images | {"gateway": "c" * 64, "observer": "b" * 64}
    new = old.model_copy(update={"images": ids, "builds": ids, "alternates": ["onion", "web"]})
    chosen = {i: old.lane(i) for i in site.config.listeners}
    calls = []
    engine = Engine(site)
    labels = {key[:24]: key for key in (*ids.values(), *old.images.values())}

    def label(image):
        return (labels[image.split(":")[-1]],) * 2

    def invoke(d, *args, **kw):
        if args[0] == "rm":
            assert args[1:3] == ("--stop", "--force")
            assert set(args[3:]) == {d.gateway(i) for i in chosen if d.lane(i) != chosen[i]}
            assert len(args) > 3
        else:
            assert args[0] == "up" and "--no-build" in args
            if calls:
                assert "--no-deps" in args and "--remove-orphans" not in args
                assert not any(a.startswith(("app-", "relay-")) for a in args)
                if any(d.lane(i) == chosen[i] and d.gateway(i) in args for i in chosen):
                    assert "--no-recreate" in args
        calls.append((d.alternates, args))

    def control(d, ingress, action, *args):
        if action == "current":
            return chosen[ingress]
        if action in ("move", "policy"):
            assert chosen[ingress] == args[0] and args[0] != args[1] == d.lane(ingress)
            chosen[ingress] = args[1]
        else:
            assert action in ("probe", "attach") and args == (d.lane(ingress),)
        return "ok"

    def report(_, d, **kw):
        assert all(chosen[i] == d.lane(i) for i in chosen)
        assert receipt(site) == d
        return dict(
            ok=True,
            kind="doctor",
            listeners=[dict(ingress=i, ok=True) for i in chosen],
            project=site.config.project,
        )

    monkeypatch.setattr(engine, "label", label)
    monkeypatch.setattr(engine, "invoke", invoke)
    monkeypatch.setattr(engine, "owned", lambda *_: ("a" * 64, None))
    monkeypatch.setattr(engine, "relay", control)
    monkeypatch.setattr(revision, "report", report)
    with site.lock():
        activate(engine, old)
        watch.store_switch(site, True)
    return engine, old, new, chosen, calls


def test_atomic_moves_preserve_app_and_listener_on_both_paths(pair, site):
    engine, old, new, chosen, calls = pair
    with site.lock():
        done = revision.switch(engine, old, new)
        assert done["continuous_entry"] and set(chosen.values()) == {"b"}
        assert revision.read(site).previous == old and not revision.read(site).pending
        assert calls[1][1][-2:] == ("alternate-onion", "alternate-web")
        assert calls[2][1][-2:] == ("observer-onion", "observer-web")
        assert calls[3][1][-2:] == ("gateway-onion", "gateway-web")
        done = revision.run(engine, new, enabled=True, rollback=True)
        assert done["change"] == "rollback" and done["continuous_entry"]
        assert set(chosen.values()) == {"a"} and receipt(site) == old
        assert len(calls) == 7


@pytest.mark.parametrize("part", ["probe", "first", "second", "after", "journal"])
@pytest.mark.parametrize("hard", [False, True])
def test_failure_at_each_handover_boundary_returns_to_one_selection(
    site, pair, monkeypatch, part, hard
):
    engine, old, new, chosen, calls = pair
    control = engine.relay
    save = revision.save

    def stop():
        if hard:
            raise KeyboardInterrupt
        raise SetupError("control unavailable")

    def fail(d, ingress, op, *args):
        if d == new and op == "probe" and part == "probe":
            stop()
        if d == new and op == "move":
            if part == "first" and ingress == "onion":
                stop()
            if part == "second" and ingress == "web":
                stop()
        result = control(d, ingress, op, *args)
        if part == "after" and d == new and op == "move" and ingress == "web":
            stop()
        return result

    def commit(site, journal):
        if part == "journal" and not journal.pending and journal.previous == old:
            stop()
        save(site, journal)

    monkeypatch.setattr(engine, "relay", fail)
    monkeypatch.setattr(revision, "save", commit)
    with site.lock():
        with pytest.raises(KeyboardInterrupt if hard else SetupError):
            revision.switch(engine, old, new)
        if hard:
            assert revision.read(site).pending
            if part == "second":
                assert chosen == {"onion": "b", "web": "a"}
            with pytest.raises(SetupError, match="--recover"):
                revision.require_idle(site)
            done = revision.run(engine, receipt(site), enabled=True, recover=True)
            assert done["change"] == "recovered"
        assert set(chosen.values()) == {"a"} and receipt(site) == old
        assert not revision.read(site).pending and not revision.read(site).previous
        assert calls[-1][1][-2:] == ("alternate-onion", "alternate-web")


@pytest.mark.parametrize("action", ["move", "policy"])
def test_idle_expiry_is_an_actionable_deferral_only_after_verified_restore(
    pair, site, monkeypatch, action
):
    engine, old, target, chosen, _ = pair
    control = engine.relay

    def busy(d, ingress, op, *args):
        if op == action and ingress == "web":
            raise IngressBusy("Вход web всё ещё занят.")
        return control(d, ingress, op, *args)

    ingress = None
    if action == "policy":
        ingress = "web"
        target = revision.with_policy(old, ingress, Policy(mode="learn"))
    monkeypatch.setattr(engine, "relay", busy)
    with site.lock():
        with pytest.raises(SetupError, match=r"Вход web.*отложено") as error:
            revision.switch(engine, old, target, ingress=ingress)
        assert ("insights" in str(error.value)) == (action == "policy")
        assert set(chosen.values()) == {"a"} and receipt(site) == old
        assert not revision.read(site).pending


def test_busy_reply_is_specific_to_live_movement(pair, monkeypatch):
    engine, old, *_ = pair
    monkeypatch.setattr(engine, "_control", lambda *_: "busy")
    for action in ("move", "policy"):
        with pytest.raises(IngressBusy, match="onion"):
            Engine.relay(engine, old, "onion", action, "a", "b")


@pytest.mark.parametrize("stopped", [False, True])
def test_restore_needs_positive_proof_before_replacing_a_lost_gateway(
    pair, site, monkeypatch, stopped
):
    engine, old, target, chosen, _ = pair
    control = engine.relay
    actions = []

    def lost(d, ingress, op, *args):
        if op == "rescue":
            assert d == old and ingress == "onion" and args == ("b", "a")
            actions.append((op, ingress))
            chosen[ingress] = "a"
            return "ok"
        return control(d, ingress, op, *args)

    def owned(d, key, ingress, *, exited=False):
        assert key == "gateway"
        if d == target and ingress == "onion":
            if not (stopped and exited):
                return None
        else:
            assert not exited
        return "a" * 64, None

    with site.lock():
        transition = revision.Change(before=old, after=target)
        revision.save(site, revision.Journal(pending=transition))
        chosen["onion"] = "b"
        monkeypatch.setattr(engine, "owned", owned)
        monkeypatch.setattr(engine, "relay", lost)
        if stopped:
            done = revision.run(engine, receipt(site), enabled=True, recover=True)
            assert done["lost_gateway"] == ["onion"] and done["change"] == "recovered"
            assert actions == [("rescue", "onion")] and set(chosen.values()) == {"a"}
            assert receipt(site) == old and not revision.read(site).pending
        else:
            with pytest.raises(SetupError, match="шлюз"):
                revision.run(engine, receipt(site), enabled=True, recover=True)
            assert chosen["onion"] == "b" and not actions and revision.read(site).pending


@pytest.mark.parametrize(
    "detail",
    [
        "exited {}",
        "running {}",
        "dead {}",
        "exited null",
        "exited {1}",
        "other",
        "ambiguous",
        "missing",
    ],
)
def test_only_verified_stopped_private_gateways_can_be_replaced(pair, site, monkeypatch, detail):
    _, original, d, *_ = pair
    e = Engine(site)
    ingress = "onion"
    service = d.gateway(ingress)
    label = d.spec(site)["services"][service]["labels"]["io.panicless.settings"]
    ident = "f" * 64

    def ps(plan, *args, **kw):
        assert plan == d and args == ("ps", "--all", "--quiet", service)
        if detail == "ambiguous":
            return ident + "\\n" + ident
        return "" if detail == "missing" else ident

    def inspect(*args, **kw):
        assert args[-1] == ident and ".State.Status" in args[-2]
        stamp = original if detail == "other" else d
        actual = "exited {}" if detail == "other" else detail
        return f"sha256:{stamp.images['gateway']} {site.project} {service} onion {label} {actual}"

    monkeypatch.setattr(e, "invoke", ps)
    monkeypatch.setattr(e, "run", inspect)
    expected = (ident, None) if detail == "exited {}" else None
    assert e.owned(d, "gateway", ingress, exited=True) == expected
    for other in ("relay", "observer"):
        with pytest.raises(ValueError):
            e.owned(d, other, ingress, exited=True)


def test_probe_failure_does_not_change_the_observer_or_shop_before_verification(pair, site):
    engine, old, new, chosen, calls = pair
    chosen["web"] = "b"
    with site.lock(), pytest.raises(SetupError):
        rolling.select(engine, old, new)
    assert len(calls) == 1


def test_observer_only_update_never_restages_the_gateway(pair, site):
    engine, old, _, chosen, calls = pair
    ids = old.images | {"observer": "b" * 64}
    new = old.model_copy(update={"images": ids, "builds": ids})
    with site.lock():
        revision.switch(engine, old, new)
    assert len(calls) == 2 and calls[1][1][-2:] == ("observer-onion", "observer-web")
    assert set(chosen.values()) == {"a"} and receipt(site) == new


def test_legacy_cli_can_read_a_completed_rollback_but_not_ignore_an_interrupted_one(site, pair):
    from panicless.stack.settings import encode, save_file

    _, current, _, _, _ = pair
    legacy = runtime(site.config, legacy=True)
    with site.lock():
        save_file(site.data / "running.json", encode(legacy.model_dump()))
        revision.save(site, revision.Journal(previous=current))
        assert not (site.data / revision.JOURNAL).exists()
        assert "alternates" not in json.loads((site.data / "running.json").read_bytes())
        assert revision.read(site).previous == current
        pending = revision.Change(before=legacy, after=current)
        revision.save(site, revision.Journal(previous=current, pending=pending))
        assert (site.data / revision.JOURNAL).is_file()
        assert not (site.data / revision.FORWARD).exists()
        with pytest.raises(SetupError, match="--recover"):
            revision.require_idle(site)
        revision.save(site, revision.Journal(previous=legacy))
        assert revision.read(site).previous == legacy


def test_side_record_cannot_inject_a_pending_transition_or_another_legacy_version(site, pair):
    from panicless.stack.settings import encode, save_file

    _, current, _, _, _ = pair
    legacy = runtime(site.config, legacy=True)
    change = revision.Change(before=legacy, after=current)
    with site.lock():
        for invalid in (
            revision.Journal(previous=legacy),
            revision.Journal(previous=current, pending=change),
            revision.Journal(),
        ):
            save_file(site.data / revision.FORWARD, encode(invalid.model_dump()))
            with pytest.raises(SetupError, match="возврате"):
                revision.read(site)


def test_inplace_replacement_or_spurious_move_is_not_a_valid_journal(pair):
    _, old, new, _, _ = pair
    for target in (
        new.model_copy(update={"alternates": []}),
        old.model_copy(update={"alternates": ["onion"]}),
    ):
        with pytest.raises(ValueError):
            revision.Change(before=old, after=target)


@pytest.mark.parametrize("part", ["drop", "add", "replace"])
def test_a_port_rebind_cannot_happen_implicitly(part, pair, site):
    engine, old, _, chosen, calls = pair
    legacy = runtime(site.config, legacy=True)
    before, after = old, legacy
    if part == "add":
        before, after = legacy, old
    if part == "replace":
        ids = old.images | {"relay": "b" * 64}
        after = old.model_copy(update={"images": ids, "builds": ids})
    with site.lock(), pytest.raises(SetupError, match="--allow-rebind"):
        revision.switch(engine, before, after)
    assert not revision.read(site).pending and len(calls) == 1


@pytest.mark.parametrize("lane", ["a", "b"])
@pytest.mark.parametrize(
    "fault", ["image", "service", "binding", "extra", "current", "missing", "ok"]
)
def test_both_halves_of_the_listener_must_belong_to_this_installation(
    site, monkeypatch, lane, fault
):
    d = runtime(site.config).model_copy(update={"alternates": ["onion"] if lane == "b" else []})
    service = d.gateway("onion")
    e = Engine(site)
    expected = d.spec(site)["services"]
    ids = {service: "a" * 64, "relay-onion": "b" * 64}
    labels = {v: k for k, v in ids.items()}
    monkeypatch.setattr(e, "invoke", lambda _d, *a, **_: ids.get(a[-1], ""))
    controls = []

    def inspect(*args, **kw):
        name = labels[args[-1]]
        key = "relay" if name == "relay-onion" else "gateway"
        if key == "relay":
            rule = {"HostIp": "0.0.0.0" if fault == "binding" else "127.0.0.1", "HostPort": "19000"}
            ports = {"8080/tcp": [rule]}
        else:
            ports = {"8080/tcp": [{}] if fault == "extra" else None}
            if fault == "missing":
                return ""
        mark = expected[name]["labels"]["io.panicless.settings"]
        image = "0" * 64 if key == "gateway" and fault == "image" else d.images[key]
        owner = "foreign" if key == "relay" and fault == "service" else site.project
        return f"sha256:{image} {owner} {name} onion {mark} " + json.dumps(ports)

    def current(ident, cmd):
        assert ident == ids["relay-onion"] and cmd == "current"
        controls.append(ident)
        return "wrong" if fault == "current" else lane

    monkeypatch.setattr(e, "run", inspect)
    monkeypatch.setattr(e, "_control", current)
    assert e.ports(d, "onion") == ({"gateway": 19000} if fault == "ok" else {})
    assert bool(controls) == (fault in ("current", "ok"))


@pytest.mark.parametrize("ingress", ["web", "onion"])
def test_mode_switch_is_local_and_never_steals_the_image_rollback(pair, site, ingress):
    e, old, target, chosen, calls = pair
    other = "onion" if ingress == "web" else "web"
    with site.lock():
        revision.switch(e, old, target)
        start = len(calls)
        result = discovery.choose(e, target, ingress, "learn", None)
        assert result["kind"] == "mode" and result["changed"] == ingress
        actual = receipt(site)
        assert chosen == {ingress: "a", other: "b"}
        assert calls[start][1][-1] == "gateway-" + ingress and len(calls) == start + 2
        assert calls[-1][1][3:] == ("alternate-" + ingress,)
        assert revision.read(site).previous == old
        before = target.spec(site)["services"]
        after = actual.spec(site)["services"]
        assert before["observer-" + ingress] == after["observer-" + ingress]
        assert before[target.gateway(other)] == after[target.gateway(other)]
        assert discovery.choose(e, actual, ingress, "learn", None)["change"] == "unchanged"
        assert len(calls) == start + 2
        revision.run(e, actual, enabled=True, rollback=True)
        rolled = receipt(site)
        assert chosen == {ingress: "b", other: "a"}
        assert rolled.images == old.images and rolled.policies == actual.policies
        assert rolled.policy(ingress).mode == "learn" and rolled.policy(other).mode == "protect"


@pytest.mark.parametrize("fresh", [True, False])
def test_review_must_still_match_after_staging_before_changing_mode(pair, site, monkeypatch, fresh):
    e, old, _, chosen, calls = pair
    checked = []

    def inspect(*args):
        checked.append(len(calls))
        return {"review": "a" * 20 if fresh or len(checked) == 1 else "b" * 20, "approved": [8]}

    monkeypatch.setattr(discovery, "inspect", inspect)
    with site.lock():
        if fresh:
            result = discovery.choose(e, old, "web", "strict", "a" * 20)
            assert result["continuous_entry"] and receipt(site).policy("web").mode == "strict"
        else:
            with pytest.raises(SetupError, match="insights"):
                discovery.choose(e, old, "web", "strict", "a" * 20)
            assert not revision.read(site).pending and receipt(site) == old
        assert chosen == {"onion": "a", "web": "b" if fresh else "a"}
        assert checked == [1, 2]


def test_crash_during_mode_change_rolls_back_the_specific_ingress(pair, site, monkeypatch):
    e, old, _, chosen, calls = pair
    control = e.relay

    def stop(*args):
        answer = control(*args)
        if args[2] == "policy":
            raise KeyboardInterrupt
        return answer

    with site.lock():
        with monkeypatch.context() as m, pytest.raises(KeyboardInterrupt):
            m.setattr(e, "relay", stop)
            discovery.choose(e, old, "onion", "observe", None)
        assert revision.read(site).pending.ingress == "onion"
        assert chosen == {"web": "a", "onion": "b"}
        revision.run(e, receipt(site), enabled=True, recover=True)
        assert chosen == {"web": "a", "onion": "a"}
        assert receipt(site) == old and revision.read(site) == revision.Journal()
        assert calls[-1][1][3:] == ("alternate-onion",)


def test_policy_journal_cannot_bundle_other_edits(pair):
    _, before, new, _, _ = pair
    changed = revision.with_policy(before, "web", Policy(mode="learn"))
    for target in (
        new,
        new.model_copy(update={"policies": changed.policies}),
        changed.model_copy(update={"alternates": ["onion"]}),
        revision.with_policy(changed, "onion", Policy(mode="learn")),
    ):
        with pytest.raises(ValueError):
            revision.Change(before=before, after=target, ingress="web")
    with pytest.raises(ValueError):
        revision.Change(before=before, after=changed)
    for names in (["web", "web"], ["missing"], ["web", "onion"]):
        with pytest.raises(ValueError):
            type(changed).model_validate(changed.model_dump() | {"alternates": names})
