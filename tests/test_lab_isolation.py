"""No host services. All policy checks run against fixed Compose output fixtures."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from examples.myshop.live import isolated


def primary(lab):
    services = {}
    for name in ("shop", "observer", "waf", "lab"):
        role = name if name != "lab" else "shop"
        image = next(k for k, v in isolated.IMAGES.items() if v == role)
        row = services[name] = {"image": image}
        if name == "lab":
            row["network_mode"] = "none"
        else:
            row["build"] = {"context": str(isolated.HERE)}
        if name in isolated.BINDINGS:
            internal, public = isolated.BINDINGS[name]
            row["ports"] = [dict(target=internal, host_ip="127.0.0.1", published=str(public))]
    return dict(
        name=lab.project,
        services=services,
        networks={"private": {"name": lab.project + "_private"}},
        volumes={"profile": {"name": lab.project + "_profile"}},
    )


def source():
    return ["-f", str(isolated.HERE / "compose.yaml")]


def test_temp_project_has_no_live_tag_port_or_volume(tmp_path, monkeypatch):
    lab = isolated.Lab(tmp_path)

    def local(argv, **kw):
        assert argv[:4] == ["docker", "compose", "-p", lab.project]
        assert argv[-3:] == ["config", "--format", "json"]
        return SimpleNamespace(stdout=json.dumps(primary(lab)))

    monkeypatch.setattr(isolated, "run", local)
    args = lab.command(isolated.PERMANENT, source())
    assert args == lab.command(isolated.PERMANENT, source())
    assert args[3] == lab.project and args[3] != isolated.PERMANENT
    data = json.loads(Path(args[-1]).read_bytes())
    for name, row in data["services"].items():
        assert row["image"] == lab.tag("shop" if name == "lab" else name)
        for port in row.get("ports", []):
            assert port["host_ip"] == "127.0.0.1" and "published" not in port
    assert data["volumes"]["profile"]["name"] == lab.project + "_profile"
    assert lab.env["COMPOSE_DISABLE_ENV_FILE"] == "1"
    assert not any(k.startswith("PANICLESS_") for k in lab.env)


@pytest.mark.parametrize(
    "bad",
    [
        "name",
        "volume",
        "network",
        "external",
        "host",
        "privileged",
        "mount",
        "service",
        "binding",
        "build",
        "foreign",
    ],
)
def test_no_foreign_stack(tmp_path, monkeypatch, bad):
    lab = isolated.Lab(tmp_path)
    data = primary(lab)
    waf = data["services"]["waf"]
    if bad == "name":
        data["name"] = isolated.PERMANENT
    elif bad == "volume":
        data["volumes"]["profile"]["name"] = "other"
    elif bad == "network":
        data["networks"]["private"]["name"] = "other"
    elif bad == "external":
        data["volumes"]["profile"]["external"] = True
    elif bad == "host":
        waf["network_mode"] = "host"
    elif bad == "privileged":
        waf["privileged"] = True
    elif bad == "mount":
        waf["volumes"] = [{"type": "bind", "source": str(tmp_path), "read_only": True}]
    elif bad == "service":
        waf["container_name"] = "foreign"
    elif bad == "binding":
        waf["ports"][0]["host_ip"] = "0.0.0.0"
    elif bad == "build":
        waf["build"]["context"] = str(tmp_path)
    else:
        waf["image"] = "panicless-myshop:local"
    monkeypatch.setattr(isolated, "run", lambda *_: SimpleNamespace(stdout=json.dumps(data)))
    with pytest.raises(ValueError):
        lab.command(isolated.PERMANENT, source())
    assert not list(tmp_path.iterdir())


def test_child_accepts_only_known_files_and_fresh_name(tmp_path):
    lab = isolated.Lab(tmp_path)
    with pytest.raises(ValueError):
        lab.command("other", source())
    with pytest.raises(ValueError):
        lab.command("panicless-qa-123456abcdef", source())
    with pytest.raises(ValueError):
        lab.command("panicless-stream-123456abcdef", source())
    with pytest.raises(ValueError):
        lab.command(isolated.PERMANENT, ["-f", str(isolated.HERE / "traffic/compose.yaml")])


def test_failed_start_restores_context_and_keeps_fixed_binding(monkeypatch):
    closed = []

    def opening(lab, **kw):
        lab.ports["waf"] = 32288
        with pytest.raises(ValueError):
            isolated.port("waf", "127.0.0.1:18765")
        assert isolated.port("waf", "127.0.0.1:32288") == 32288
        raise OSError("failed")

    monkeypatch.setattr(isolated.Lab, "start", opening)
    monkeypatch.setattr(isolated.Lab, "stop", lambda lab: closed.append(lab.project))
    with pytest.raises(OSError), isolated.disposable():
        pytest.fail("unexpected launch")
    assert len(closed) == 1 and closed[0].startswith("panicless-qa-")
    assert isolated.port("waf", "127.0.0.1:18765") == 18765 and not isolated.environment()


def test_no_retagging_or_stopping_an_existing_image(tmp_path, monkeypatch):
    lab = isolated.Lab(tmp_path)
    calls = []

    def exists(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="unix:///local")

    monkeypatch.setattr(isolated, "run", exists)
    with pytest.raises(ValueError):
        lab.start(tor=True, measure=False)
    lab.stop()
    assert all("inspect" in cmd for cmd in calls) and not lab.built


def test_disposal_refuses_different_owner(tmp_path, monkeypatch):
    lab = isolated.Lab(tmp_path)
    lab.built = {"waf"}
    monkeypatch.setattr(lab, "main", lambda *a: None)

    def unknown(argv, **kw):
        assert argv[:3] == ["docker", "image", "inspect"] and argv[-1] == lab.tag("waf")
        return SimpleNamespace(returncode=0, stdout="other")

    monkeypatch.setattr(isolated, "run", unknown)
    with pytest.raises(ValueError):
        lab.stop()


def test_safe_progress_when_stopped_before_launch(tmp_path, monkeypatch, capsys):
    from contextlib import contextmanager

    from examples import acceptance

    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "test"\n')
    monkeypatch.setattr(acceptance, "ROOT", tmp_path)
    monkeypatch.setattr("sys.argv", ["acceptance", "--isolated", "--tor", "--measure"])

    def offline(base):
        (base / "tests.json").write_text("{}")
        return {"passed": 1, "portability": 0}

    @contextmanager
    def stopped(*, tor, measure):
        assert tor and measure
        raise OSError("private marker")
        yield

    monkeypatch.setattr(acceptance, "tests", offline)
    monkeypatch.setattr(acceptance, "examples", lambda base: [])
    monkeypatch.setattr(isolated, "disposable", stopped)
    monkeypatch.setattr(acceptance, "host_check", lambda: pytest.fail("Unexpected HTTP"))
    assert acceptance.main() == 2
    (report,) = tmp_path.glob("reports/acceptance/*/acceptance.json")
    data = json.loads(report.read_bytes())
    assert data["stage"] == "запуск отдельного магазина"
    assert data["exit"] == 2 and data["isolated"] and not data["live"]
    output = capsys.readouterr()
    assert "private marker" not in output.out + output.err + report.read_text()
    assert data["stage"] in output.err
