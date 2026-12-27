"""Safety properties at the CLI, configuration, engine and reporting boundaries."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from panicless.__main__ import main
from panicless.stack import health
from panicless.stack.bundle import contexts, tag
from panicless.stack.compose import Deployment
from panicless.stack.engine import Engine, activate, receipt
from panicless.stack.settings import (
    Listener,
    Origin,
    SetupError,
    Site,
    initialize,
    load,
    save_file,
)
from panicless.stream.model import State
from panicless.stream.monitor import Monitor


@pytest.fixture
def site(tmp_path):
    p = tmp_path / "panicless.json"
    initialize(
        p,
        project="shop",
        environment="local",
        origin=Origin(upstream="http://app:8000", example="myshop"),
        listeners=dict(web=Listener(), onion=Listener()),
    )
    return Site(p)


def runtime(config):
    hashes = {k: tag(v) for k, v in contexts(config).items()}
    return Deployment(config=config, builds=hashes, images=hashes)


def test_cli_is_local_private_and_idempotent(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Engine, "connect", lambda *_: pytest.fail("Unexpected Docker access"))

    def call(*args):
        monkeypatch.setattr(sys, "argv", ["panicless", *args, "--json"])
        code = main()
        return code, json.loads(capsys.readouterr().out)

    assert call("doctor")[0] == 2
    assert call("init", "--example", "myshop", "--ingress", "both")[0] == 0
    p = tmp_path / "panicless.json"
    assert p.stat().st_mode & 0o777 == 0o600
    initial = p.read_bytes()
    assert call("init", "--name", "test")[0] == 2
    assert p.read_bytes() == initial
    assert call("doctor")[0] == 2
    assert (tmp_path / ("." + Site(p).project)).stat().st_mode & 0o777 == 0o700
    assert call("down")[0] == 0


@pytest.mark.parametrize(
    "opts",
    [
        ["--ingress", "onion", "--port", "8080"],
        ["--onion-port", "2244"],
        ["--port", "400"],
        ["--port", "70000"],
        ["--port", "7010", "--panel-port", "7010"],
        ["--name", "$username"],
        ["--health", "/api/orders"],
        ["--upstream", "http://app:8000"],
        ["--upstream", "http://user:example@service:8080"],
    ],
)
def test_bad_flags_never_write_or_echo(tmp_path, monkeypatch, capsys, opts):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["panicless", "init", "--yes", *opts])
    assert main() == 2 and not list(tmp_path.iterdir())
    assert opts[-1] not in capsys.readouterr().err


def test_wizard_reads_only_values(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    answers = iter(["http://api:9000", "owned", "/ready", "orders", "onion"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda question: next(answers))
    monkeypatch.setattr(sys, "argv", ["panicless", "init"])
    assert main() == 0
    config = load(tmp_path / "panicless.json")
    assert config.application.network == "owned" and config.application.health == "/ready"
    assert config.project == "orders" and set(config.listeners) == {"onion"}
    assert "panicless up" in capsys.readouterr().out


@pytest.mark.parametrize(
    "url",
    [
        "https://service:8000",
        "http://localhost:9000",
        "http://127.0.0.1:8000",
        "http://service:90000",
        "http://service:1/path",
        "http://service:1?token=hidden",
        "http://service:1\n",
        "http://x.example:8000",
        "http://a:1000$UNTRUSTED",
    ],
)
def test_closed_origin_grammar(url):
    with pytest.raises(ValueError):
        Origin(upstream=url, network="owned")


@pytest.mark.parametrize(
    "health_path",
    ["/", "/nginx_status", "/__panicless_check__", "/health?a", "/a\nreturn", "/../app", "/$VAR"],
)
def test_health_path_is_separate(health_path):
    with pytest.raises(ValueError):
        Origin(upstream="http://app:8080", network="owned", health=health_path)


def test_isolated_projects_and_bindings(site, tmp_path):
    clone = tmp_path / "second.json"
    clone.write_bytes(site.path.read_bytes())
    assert Site(clone).project != site.project
    config = site.config
    assert config.scope("web") != config.scope("onion")
    assert config.scope("web") != config.model_copy(update={"environment": "prod"}).scope("web")
    spec = runtime(config).spec(site)
    assert len(spec["services"]) == 6 and len(spec["volumes"]) == 4
    for name, value in spec["services"].items():
        assert value["cap_drop"] == ["ALL"]
        assert all(p.startswith("127.0.0.1:") for p in value.get("ports", []))
        assert not name.startswith("app") or "ports" not in value
        assert value["logging"]["driver"] == "none"
        assert not value.get("privileged")
        assert "docker.sock" not in str(value)
    assert len(spec["networks"]) == 3
    assert (
        spec["networks"]["monitor"]["driver_opts"]["com.docker.network.bridge.enable_icc"]
        == "false"
    )
    for service in ("app", "gateway"):
        a, b = [spec["services"][service + "-" + p] for p in ("web", "onion")]
        assert not set(a["networks"]) & set(b["networks"])
    assert spec["services"]["app-onion"]["environment"]["MYSHOP_INGRESS"] == "onion"


@pytest.mark.parametrize("host", [False, True])
def test_origin_has_no_demo_or_secret_mount(site, host):
    app = Origin(
        upstream="http://host.docker.internal:9000" if host else "http://api:9000",
        network=None if host else "owned",
    )
    config = site.config.model_copy(update={"application": app})
    assert set(contexts(config)) == {"gateway", "observer"}
    assert set(contexts(config)["gateway"]) == {
        "Dockerfile",
        "export.js",
        "controller.js",
        "logging.conf.template",
        "cors.conf.template",
        "controls.conf",
    }
    spec = runtime(config).spec(site)
    if not host:
        assert spec["networks"]["origin"] == {"external": True, "name": "owned"}
    s = spec["services"]["gateway-web"]
    assert s["environment"]["MYSHOP_ORDER_GUARD"] == "off"
    assert ("extra_hosts" in s) == host


def test_foreign_file_lock_and_mutation(site, tmp_path):
    target = tmp_path / "other"
    target.write_bytes(b"untouched")
    ref = tmp_path / "ref"
    ref.symlink_to(target)
    with pytest.raises(SetupError):
        save_file(ref, b"changed")
    assert target.read_bytes() == b"untouched"
    with pytest.raises(SetupError):
        load(ref)
    with site.lock(), pytest.raises(SetupError), site.lock():
        pass
    site.path.write_text('{"project":"a","project":"b"}')
    with pytest.raises(SetupError), site.lock():
        pass
    site.data.chmod(0o755)
    with pytest.raises(SetupError), site.lock():
        pass


def test_context_does_not_read_env_files_or_remote_daemons(site, monkeypatch):
    monkeypatch.setenv("COMPOSE_FILE", "untrusted")
    monkeypatch.setenv("DOCKER_HOST", "tcp://not-a-local-engine:4411")
    e = Engine(site)
    assert "COMPOSE_FILE" not in e.env
    assert e.env["COMPOSE_DISABLE_ENV_FILE"] == "1"
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: pytest.fail("premature connection"))
    with pytest.raises(SetupError):
        e.connect()


def test_offline_never_builds(site, monkeypatch):
    e = Engine(site)
    monkeypatch.setattr(e, "label", lambda *a, **k: ("", ""))
    monkeypatch.setattr(e, "run", lambda *_a, **_k: pytest.fail("unexpected build"))
    with pytest.raises(SetupError):
        e.prepare(offline=True)


def test_ports_require_owned_image_and_loopback(site, monkeypatch):
    e = Engine(site)
    d = runtime(site.config)
    monkeypatch.setattr(
        e, "invoke", lambda _d, *a, **_k: "a" * 64 if a[-1] == "gateway-web" else ""
    )
    match = d.spec(site)["services"]["gateway-web"]["labels"]["io.panicless.settings"]

    def ports(owner=site.project, local="127.0.0.1", digest=d.images["gateway"]):
        mapping = json.dumps({"8080/tcp": [{"HostIp": local, "HostPort": "40123"}]})
        reply = f"sha256:{digest} {owner} gateway-web web {match} {mapping}"
        monkeypatch.setattr(e, "run", lambda *_a, **_k: reply)
        return e.ports(d, "web")

    assert ports() == {"gateway": 40123}
    assert ports(owner="other") == ports(local="0.0.0.0") == ports(digest="0" * 64) == {}


def test_failed_change_keeps_old_receipt_and_reactivates(site, monkeypatch):
    e = Engine(site)
    a = runtime(site.config)
    b = runtime(site.config.model_copy(update={"environment": "next"}))
    calls = []

    def invoke(d, *args, **kw):
        calls.append(d)
        if d == b:
            raise SetupError("Problem")

    def label(name):
        h = next(h for h in a.images.values() if name.endswith(h[:24]))
        return h, h

    monkeypatch.setattr(e, "label", label)
    monkeypatch.setattr(e, "invoke", invoke)
    with site.lock():
        activate(e, a)
        with pytest.raises(SetupError):
            activate(e, b)
        assert calls == [a, b, a] and receipt(site) == a


@pytest.mark.parametrize(
    "missing",
    [
        "nonce",
        "upstream",
        "profile",
        "delivery",
        "storage",
        "pulse",
        "role",
        "invalid_body",
        "canary",
        "gateway",
        "observer",
        "none",
    ],
)
def test_no_false_doctor_confirmation(site, monkeypatch, missing):
    config = site.config
    now = int(time.time())
    m = Monitor(State(scope=config.scope("onion" if missing == "profile" else "web")), now)
    m.receive(b"<14>Jan  1 00:00:00 panicless: v2|pall|200|1|0.001|1", now)
    m.storage_ok = missing != "storage"
    if missing == "delivery":
        m.invalidate(now)
    s = m.snapshot(now)
    assert m.pulses == 1
    counts = iter([1, 1 if missing == "pulse" else 2])
    ticks = iter([1, 1, 6])
    monkeypatch.setattr(health, "snapshot", lambda _: (next(counts), s))
    monkeypatch.setattr(health.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(health.time, "sleep", lambda _t: None)

    def fetch(port, path, nonce=None):
        h = {"x-panicless-proxy": health.PROXY, "x-content-type-options": "nosniff"}
        if nonce:
            h.update(
                {
                    "x-panicless-upstream": "1" if missing == "canary" else "0",
                    "x-panicless-proof": "no" if missing == "nonce" else nonce,
                }
            )
            return 403, h, b""
        h["x-panicless-upstream"] = "0" if missing == "upstream" else "1"
        return (
            200,
            h,
            "{"
            if missing == "invalid_body"
            else json.dumps({"build": "C", "ingress": "onion" if missing == "role" else "web"}),
        )

    monkeypatch.setattr(health, "fetch", fetch)
    ports = {"gateway": 4040, "observer": 5050}
    ports.pop(missing, None)
    result = health.examine(config, "web", ports)
    assert result["ok"] == (missing == "none")
    if missing == "invalid_body":
        assert not result["application"]
    if result["ok"]:
        assert result["learning"] == "warming"


@pytest.mark.parametrize("role", ["app", "observer", "gateway"])
@pytest.mark.parametrize("mask", [0o077, 0o027, 0o002])
def test_unprivileged_images_receive_readable_distribution_only(site, role, mask, monkeypatch):
    context = contexts(site.config)[role]
    engine = Engine(site)
    seen = []

    def build(operation, *args, **_):
        assert operation == "build"
        root = Path(args[-1])
        assert root.parent == site.data and root.stat().st_mode & 0o777 == 0o700
        assert site.data.stat().st_mode & 0o777 == 0o700
        assert site.path.stat().st_mode & 0o777 == 0o600
        for file in root.rglob("*"):
            if file.is_dir():
                assert file.stat().st_mode & 0o777 == 0o755
            else:
                assert file.stat().st_mode & 0o777 == 0o644
                assert file.read_bytes() == context[file.relative_to(root).as_posix()]
        seen.append(root)

    monkeypatch.setattr(engine, "run", build)
    monkeypatch.setattr(
        engine,
        "label",
        lambda _, optional=False: ("", "") if optional else ("a" * 64, tag(context)),
    )
    with site.lock():
        before = os.umask(mask)
        try:
            assert engine.build(role, context) == (tag(context), "a" * 64)
        finally:
            assert os.umask(before) == mask
    assert len(seen) == 1 and not seen[0].exists()


@pytest.mark.parametrize(
    "role,inner,assigned", [("gateway", 8080, 40231), ("observer", 8090, 40232)]
)
@pytest.mark.parametrize(
    "case",
    [
        "service",
        "ingress",
        "stale",
        "extra",
        "multiple",
        "missing",
        "invalid",
        "scalar",
        "empty",
        "number",
        "signed",
        "prefixed",
        "reserved",
        "high",
        "ok",
    ],
)
def test_doctor_only_uses_the_configured_endpoint(site, monkeypatch, role, inner, assigned, case):
    site.config.listeners["onion"] = Listener(port=40231, panel_port=40232)
    e = Engine(site)
    d = runtime(site.config)
    service = role + "-onion"
    monkeypatch.setattr(e, "invoke", lambda _d, *a, **_k: "a" * 64 if a[-1] == service else "")
    match = d.spec(site)["services"][service]["labels"]["io.panicless.settings"]
    port = str(assigned)
    bad = {
        "number": assigned,
        "signed": "+" + port,
        "prefixed": "0" + port,
        "stale": "40311",
        "reserved": "80",
        "high": "65536",
    }
    rule = {"HostIp": "127.0.0.1", "HostPort": bad.get(case, port)}
    if case == "missing":
        del rule["HostPort"]
    entry = {"multiple": [rule, rule], "empty": [None], "scalar": 1}.get(case, [rule])
    data = {f"{inner}/tcp": entry, "80/tcp": [rule] if case == "extra" else None}

    def inspect(*args, **kwargs):
        template = args[-2]
        labels = [site.project]
        if "com.docker.compose.service" in template:
            labels.append(role + "-web" if case == "service" else service)
        if "io.panicless.ingress" in template:
            labels.append("web" if case == "ingress" else "onion")
        payload = "{" if case == "invalid" else json.dumps(data)
        return " ".join(["sha256:" + d.images[role], *labels, match, payload])

    monkeypatch.setattr(e, "run", inspect)
    assert e.ports(d, "onion") == ({role: assigned} if case == "ok" else {})


@pytest.mark.parametrize("count", ["", "-1", "+1", " 1", "1_2", "01", "9" * 20, "5", "0"])
def test_doctor_pulse_is_a_bounded_decimal(site, monkeypatch, count):
    now = int(time.time())
    reading = Monitor(State(scope=site.config.scope("web")), now).snapshot(now)
    headers = {"content-type": "application/json", "x-panicless-pulses": count}
    monkeypatch.setattr(health, "fetch", lambda *a: (200, headers, reading.model_dump_json()))
    if count in ("5", "0"):
        assert health.snapshot(40231) == (int(count), reading)
    else:
        with pytest.raises(ValueError):
            health.snapshot(40231)
