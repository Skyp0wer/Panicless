"""A change in a gateway's expected CRS must not change the process owning its port."""

import asyncio
import json
from email.message import Message
from types import SimpleNamespace

import pytest
from test_installer import runtime
from test_installer import site as site

from panicless.stack import bundle, health, relay, revision, rolling, selector
from panicless.stack.compose import Deployment
from panicless.stack.engine import Engine

# Synthetic version field, never an assertion about an installed ruleset.
TRIAL = "4.123.99"


def test_rule_marker_is_pinned_by_the_gateway_and_outside_the_listener(site, monkeypatch):
    recipe = bundle.gateway(site.config)
    assert ("OWASP CRS ver." + bundle.CRS + "'").encode() in recipe["Dockerfile"]
    assert health.PROXY == "modsecurity-crs/" + bundle.CRS
    assert health.PROXY.encode() in recipe["logging.conf.template"]
    fixed = bundle.relay()
    assert all(health.PROXY.encode() not in data for data in fixed.values())
    monkeypatch.setattr(bundle, "CRS", TRIAL)
    assert bundle.relay() == fixed
    with pytest.raises(bundle.SetupError):
        bundle.gateway(site.config)


def test_version_is_bound_to_image_changes_and_survives_rollback(site):
    old = runtime(site.config)
    ids = old.images | {"gateway": "c" * 64}
    next_ = old.model_copy(
        update={"images": ids, "builds": ids, "alternates": ["onion", "web"], "crs": TRIAL}
    )
    change = revision.Change(before=old, after=next_)
    assert revision.Change.model_validate_json(change.model_dump_json()) == change
    assert rolling.available(old, next_)
    assert revision.images(next_, old) == old
    assert not old.model_dump().get("crs")
    assert old.crs == "4.32.0"
    same_image = old.model_copy(update={"crs": TRIAL})
    with pytest.raises(ValueError):
        revision.Change(before=old, after=same_image)


@pytest.mark.parametrize("bad", ["", "4", ".0.3", "4.32.0\n", "4.32.-1", "4 32.0", "4.32.00000"])
def test_bad_version_never_reaches_a_selector_or_a_receipt(site, bad):
    with pytest.raises(ValueError):
        Deployment.model_validate(runtime(site.config).model_dump() | {"crs": bad})
    with pytest.raises(ValueError):
        selector.request(["probe", "a", bad])


def test_command_version_is_always_selected_by_the_target_receipt(site):
    current = runtime(site.config)
    future = current.model_copy(update={"crs": TRIAL})
    seen = []
    engine = SimpleNamespace(owned=lambda *_: ("id", 1), _control=lambda *args: seen.append(args))
    for target in (future, current):
        for command in ("probe b", "attach b", "move a b", "policy a b", "rescue a b"):
            tokens = command.split()
            Engine.relay(engine, target, "onion", *tokens)
            assert seen[-1] == ("id", *tokens, target.crs)
        for action in ("timing", "current"):
            Engine.relay(engine, target, "onion", action)
            assert seen[-1] == ("id", action)


@pytest.mark.parametrize("mismatch", ["application", "canary", None])
def test_preflight_and_live_proofs_both_check_the_target_pin(site, monkeypatch, mismatch):
    monkeypatch.setenv("HEALTH", "/health")
    monkeypatch.setenv("SHOP", "1")
    monkeypatch.setenv("INGRESS", "web")
    monkeypatch.setenv("CANARY", "/api/control")

    def exchange(client, path, *, nonce=None, keep=False):
        headers = Message()
        if keep:
            headers["Connection"] = "close"
        actual = "application" if nonce is None else "canary"
        version = bundle.CRS if mismatch == actual else TRIAL
        headers["X-Panicless-Proxy"] = "modsecurity-crs/" + version
        headers["X-Panicless-Upstream"] = "1" if nonce is None else "0"
        headers["X-Content-Type-Options"] = "nosniff"
        if nonce:
            headers["X-Panicless-Proof"] = nonce
            return 403, headers, b""
        return 200, headers, json.dumps({"build": "C", "ingress": "web"}).encode()

    def fetch(port, path, *, nonce=None):
        code, h, body = exchange(None, path, nonce=nonce)
        return code, {k.lower(): v for k, v in h.items()}, body

    monkeypatch.setattr(relay, "exchange", exchange)
    monkeypatch.setattr(health, "fetch", fetch)
    cmd = relay.Listener("a").command("probe b " + TRIAL)
    if mismatch:
        with pytest.raises(ValueError):
            asyncio.run(cmd)
    else:
        assert asyncio.run(cmd) == "ok"
    status = health.examine(site.config, "web", {"gateway": 4001}, crs=TRIAL)
    assert status["application"] == (mismatch != "application")
    assert status["control"] == (mismatch != "canary")


@pytest.mark.parametrize("mismatch", ["upstream", "crs", "canary", "connection", "duplicate", None])
def test_probe_also_covers_the_short_http_path(monkeypatch, mismatch):
    monkeypatch.setenv("HEALTH", "/health")
    monkeypatch.setenv("SHOP", "1")
    monkeypatch.setenv("INGRESS", "onion")
    monkeypatch.setenv("CANARY", "/api/control")
    seen = []

    def exchange(client, path, *, nonce=None, keep=False):
        short = client.path == "/run/b/check.sock"
        seen.append((client.path, path))
        assert keep == short
        h = Message()
        h["Connection"] = (
            "keep-alive" if short and mismatch == "connection" or not short else "close"
        )
        if short and mismatch == "duplicate":
            h["Connection"] = "close"
        h["X-Panicless-Proxy"] = "modsecurity-crs/" + (
            bundle.CRS if short and mismatch == "crs" else TRIAL
        )
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Panicless-Upstream"] = "0" if nonce or (short and mismatch == "upstream") else "1"
        if nonce:
            h["X-Panicless-Proof"] = "different" if short and mismatch == "canary" else nonce
            return 403, h, b""
        return 200, h, json.dumps({"build": "C", "ingress": "onion"}).encode()

    monkeypatch.setattr(relay, "exchange", exchange)
    task = relay.Listener("a").command("probe b " + TRIAL)
    if mismatch:
        with pytest.raises(ValueError):
            asyncio.run(task)
    else:
        assert asyncio.run(task) == "ok"
        assert seen == [
            (f"/run/b/{sock}.sock", path)
            for sock in ("probe", "check")
            for path in ("/health", "/api/control")
        ]
