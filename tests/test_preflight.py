"""Pre-installation checks read only the local daemon and keep the target untouched."""

import json
import socket
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from panicless.__main__ import main
from panicless.stack import preflight
from panicless.stack.bundle import contexts, tag
from panicless.stack.compose import image_name
from panicless.stack.engine import Engine
from panicless.stack.settings import Listener, Origin, SetupError, Site, initialize


@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("Unexpected socket"))
    state = {
        "calls": [],
        "cached": {},
        "engine": "28.1.1",
        "compose": "v2.39.0-desktop.1",
        "endpoint": "unix:///var/run/docker.sock",
        "network": "shop-edge",
    }

    def run(argv, **kwargs):
        assert argv[0] == "docker" and kwargs["cwd"] != tmp_path
        assert kwargs["stdin"] == subprocess.DEVNULL and kwargs["input"] is None
        state["calls"].append(argv[1:])
        if argv[1:3] == ["image", "inspect"]:
            result = state["cached"].get(argv[-1])
            if not result:
                error = state.get("image_error", b"Error response from daemon: No such image")
                return subprocess.CompletedProcess(argv, 1, b"", error)
        elif argv[1:3] == ["network", "inspect"]:
            assert argv[-1] == "shop-edge"
            result = state["network"]
        elif argv[1:3] == ["context", "inspect"]:
            result = state["endpoint"]
        elif argv[1:3] == ["version", "--format"]:
            result = state["engine"]
        elif argv[1:] == ["compose", "version", "--short"]:
            result = state["compose"]
        else:
            pytest.fail(f"Unexpected operation {argv}")
        if result is None:
            return subprocess.CompletedProcess(argv, 1, b"", b"private details")
        return subprocess.CompletedProcess(argv, 0, result.encode(), b"")

    monkeypatch.setattr(subprocess, "run", run)
    return state


def cli(monkeypatch, capsys, *args, status=0):
    monkeypatch.setattr(sys, "argv", ["panicless", "preflight", *args, "--json"])
    assert main() == status
    stdout, stderr = capsys.readouterr()
    assert "private" not in stdout and not stderr
    data = json.loads(stdout)
    assert data["ok"] == (status == 0) and data["kind"] == "preflight"
    return data


def config(path):
    return initialize(
        path,
        project="demo",
        environment="local",
        origin=Origin(upstream="http://orders:8000", network="shop-edge"),
        listeners={"onion": Listener()},
    )


def test_new_demo_no_side_effects(tmp_path, local, monkeypatch, capsys):
    before = cli(monkeypatch, capsys)
    assert before["source"] == "demo" and before["ingress"] == ["web"]
    assert before["compose"] == "2.39.0" and not before["upgrade_docker"]
    assert not before["protection_checked"] and not before["offline_ready"]
    assert before["missing"] == ["gateway", "observer", "relay", "app"]
    after = cli(monkeypatch, capsys, "--offline", status=2)
    assert after["missing"] == before["missing"]
    assert not list(tmp_path.iterdir())
    assert len(local["calls"]) == 14


@pytest.mark.parametrize("custom", [True, False])
def test_cached_managed_service(tmp_path, local, monkeypatch, capsys, custom):
    output = tmp_path / ("shop.json" if custom else "panicless.json")
    site = config(output)
    original = output.read_bytes()
    for key, context in contexts(site).items():
        digest = tag(context)
        local["cached"][image_name(key, digest)] = "sha256:" + "1" * 64 + " " + digest
    option = ["--config", str(output)] if custom else []
    result = cli(monkeypatch, capsys, "--offline", *option)
    assert result["offline_ready"] and not result["missing"]
    assert result["source"] == "settings" and result["ingress"] == ["onion"]
    assert output.read_bytes() == original and list(tmp_path.iterdir()) == [output]
    assert sum(c[:2] == ["image", "inspect"] for c in local["calls"]) == 3
    key = next(iter(local["cached"]))
    local["cached"][key] = "sha256:" + "1" * 64 + " " + "2" * 64
    assert "Метка" in cli(monkeypatch, capsys, *option, status=2)["error"]


@pytest.mark.parametrize("bad", ["missing", "link", "malformed"])
def test_invalid_config_never_falls_back_to_demo(bad, local, monkeypatch, capsys):
    path = Path("panicless.json")
    args = []
    if bad == "link":
        path.symlink_to("missing")
    elif bad == "malformed":
        path.write_text("{}")
    else:
        args = ["--config", str(path)]
    assert cli(monkeypatch, capsys, *args, status=2)["error"]
    assert not local["calls"]


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("endpoint", "tcp://private:1234", "Удалённый"),
        ("compose", "v2.19.9", "2.20"),
        ("compose", None, "2.20"),
        ("engine", None, "Запустите"),
        ("engine", "29.9.9 private", "определить"),
        ("image_error", b"private denied", "кэш"),
        ("network", "private", "Сеть"),
    ],
)
def test_preflight_reports_only_actionable_errors(local, monkeypatch, capsys, key, value, message):
    config(Path("panicless.json"))
    local[key] = value
    assert message in cli(monkeypatch, capsys, status=2)["error"]


def test_preflight_refuses_old_docker_without_recommending_launch(local, monkeypatch, capsys):
    local["engine"] = "27.5.0+build"
    value = preflight.inspect(None)
    assert value["upgrade_docker"] and not value["ok"] and not value["offline_ready"]
    assert cli(monkeypatch, capsys, status=2)["upgrade_docker"]
    preflight.display(value)
    output = capsys.readouterr().out
    assert "28+" in output and "panicless up" not in output and "panicless doctor" not in output
    assert "build" not in output


def test_missing_docker(local, monkeypatch, capsys):
    def missing(*args, **kwargs):
        raise FileNotFoundError("private")

    monkeypatch.setattr(subprocess, "run", missing)
    assert "Docker" in cli(monkeypatch, capsys, status=2)["error"]


def test_plain_version_outside_repository(local, monkeypatch, capsys):
    manifest = Path(__file__).resolve().parents[1] / "pyproject.toml"
    expected = tomllib.loads(manifest.read_text())["project"]["version"]
    Path("pyproject.toml").write_text("[project]\nname='panicless-release-core'\nversion='false'")
    monkeypatch.setattr(sys, "argv", ["panicless", "--version"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0 and capsys.readouterr().out.strip() == f"panicless {expected}"
    assert not local["calls"]


@pytest.mark.parametrize("version", ["v2.20", "2.20.1", "5.0.5-desktop.1", "29.1.0~beta.2"])
def test_vendor_suffix(version):
    assert Engine.version(version) == version.lstrip("v").split("-")[0].split("~")[0]


@pytest.mark.parametrize("legacy", ["v27.5.0+build", "26.0.1", "20.10.3"])
def test_legacy_engine_allows_stop_and_snapshot_but_no_launch(local, legacy, monkeypatch, capsys):
    path = Path("panicless.json")
    config(path)
    local["engine"] = legacy
    engine = Engine(Site(path))
    with pytest.raises(SetupError, match="28"):
        engine.connect()
    assert engine.connect(allow_legacy=True)[0] == legacy
    monkeypatch.setattr(sys, "argv", ["panicless", "up", "--json"])
    assert main() == 2
    assert "28" in json.loads(capsys.readouterr().out)["error"]
    assert all(c[0] in ("context", "version", "compose") for c in local["calls"])
