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


@pytest.mark.parametrize(
    ("mode", "tor"),
    [
        ("check", False),
        ("demo", False),
        ("defense", False),
        ("traffic", False),
        ("traffic-test", False),
        ("onion", True),
        ("both", True),
        ("traffic-onion", True),
    ],
)
def test_individual_mode_uses_the_same_disposable_lab(monkeypatch, tmp_path, mode, tor):
    from examples.myshop.live import __main__ as command

    visits = []

    def start(lab, **options):
        assert options == {"tor": tor, "measure": False}
        assert lab.project != isolated.PERMANENT
        visits.append("start")

    def exercise(name, directory):
        assert name == mode and directory.parent == tmp_path / "reports" / "myshop"
        assert isolated.LIVE.get() is not None
        visits.append("run")
        return 1

    monkeypatch.setattr(command, "ROOT", tmp_path)
    monkeypatch.setattr(isolated.Lab, "start", start)
    monkeypatch.setattr(isolated.Lab, "stop", lambda _: visits.append("stop"))
    monkeypatch.setattr(command, "run", exercise)
    monkeypatch.setattr("sys.argv", ["myshop", mode, "--isolated"])
    assert command.main() == 1
    assert visits == ["start", "run", "stop"] and isolated.LIVE.get() is None


@pytest.mark.parametrize("stage", ["start", "run", "stop"])
def test_failed_lab_never_falls_back_to_fixed_ports_or_prints_raw_errors(
    monkeypatch, capsys, stage
):
    from examples.myshop.live import __main__ as command

    visits = []

    def step(name):
        visits.append(name)
        if name == stage:
            raise OSError("private-docker-error")
        return 0

    monkeypatch.setattr(isolated.Lab, "start", lambda *a, **k: step("start"))
    monkeypatch.setattr(isolated.Lab, "stop", lambda *_: step("stop"))
    monkeypatch.setattr(command, "run", lambda *_: step("run"))
    monkeypatch.setattr("sys.argv", ["myshop", "check", "--isolated"])
    assert command.main() == 2
    assert visits == (["start", "stop"] if stage == "start" else ["start", "run", "stop"])
    assert isolated.LIVE.get() is None
    err = capsys.readouterr().err
    assert "Docker" in err and "private-docker-error" not in err


def test_disposable_labs_mount_only_copies_of_bundled_files(tmp_path, monkeypatch):
    lab = isolated.Lab(tmp_path)
    data = primary(lab)
    source_file = isolated.HERE / "traffic/traffic.conf.template"
    mode = source_file.stat().st_mode
    data["services"]["waf"]["volumes"] = [
        dict(type="bind", source=str(source_file), read_only=True, target="/etc/test.conf")
    ]
    monkeypatch.setattr(isolated, "run", lambda *_a, **_k: SimpleNamespace(stdout=json.dumps(data)))
    rendered = lab.render(lab.project, source())
    mount = rendered["services"]["waf"]["volumes"][0]
    copy = Path(mount["source"])
    assert mount["read_only"] and copy.is_relative_to(tmp_path)
    assert copy.read_bytes() == source_file.read_bytes() and source_file.stat().st_mode == mode
    assert copy.stat().st_mode & 0o777 == 0o444


@pytest.mark.parametrize("version", ["27.9.9", "unknown"])
def test_separate_shop_requires_local_port_isolation(tmp_path, monkeypatch, version):
    lab = isolated.Lab(tmp_path)

    def inspect(argv, **kwargs):
        if argv[1] == "context":
            return SimpleNamespace(stdout="unix:///local")
        if argv[1] == "version":
            return SimpleNamespace(stdout=version)
        if argv[1:3] == ["image", "inspect"]:
            return SimpleNamespace(returncode=1)
        pytest.fail("No build, Compose or port access on unsupported Engine")

    monkeypatch.setattr(isolated, "run", inspect)
    with pytest.raises(ValueError):
        lab.start(tor=False, measure=False)
    assert not lab.built


@pytest.mark.parametrize(
    "name,measure", [("weak_shop", False), ("buyers", False), ("traffic", True)]
)
@pytest.mark.parametrize("stage", ["start", "run", "stop", "ok"])
def test_benchmark_never_uses_permanent_shop_on_failure(monkeypatch, name, measure, stage):
    calls = []

    def visit(step):
        assert isolated.LIVE.get() is not None
        calls.append(step)
        if step == stage:
            raise OSError("private-error")

    def start(lab, **options):
        assert options == dict(tor=False, measure=measure)
        assert lab.project != isolated.PERMANENT
        visit("start")

    monkeypatch.setattr("sys.argv", [name, "--isolated"])
    monkeypatch.setattr(isolated.Lab, "start", start)
    monkeypatch.setattr(isolated.Lab, "stop", lambda _lab: visit("stop"))
    actual = isolated.benchmark(lambda: visit("run") or 1, measure=measure)
    assert actual == (1 if stage == "ok" else 2)
    assert calls == (["start", "stop"] if stage == "start" else ["start", "run", "stop"])
    assert isolated.LIVE.get() is None


@pytest.mark.parametrize("interrupted", [False, True])
def test_record_live_failures_even_when_a_later_measurement_stops(
    tmp_path, monkeypatch, capsys, interrupted
):
    from contextlib import nullcontext

    from examples import acceptance

    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "test"\n')
    monkeypatch.setattr(acceptance, "ROOT", tmp_path)
    monkeypatch.setattr("sys.argv", ["acceptance", "--isolated", "--tor", "--measure"])

    def offline(base):
        (base / "tests.json").write_text("{}")
        return {"passed": 1, "portability": 0}

    def stop(base, lab):
        assert "traffic-onion" in capsys.readouterr().err
        if interrupted:
            raise ValueError("private marker")
        return {}

    monkeypatch.setattr(acceptance, "tests", offline)
    monkeypatch.setattr(acceptance, "examples", lambda base: [])
    monkeypatch.setattr(isolated, "disposable", lambda **kwargs: nullcontext())
    monkeypatch.setattr(acceptance, "host_check", lambda: {})
    monkeypatch.setattr(acceptance.rehearsal, "run", lambda: {})
    monkeypatch.setattr(
        acceptance, "run", lambda name, path: {"check": 1, "traffic-onion": 2}.get(name, 0)
    )
    monkeypatch.setattr(acceptance, "measurements", stop)
    monkeypatch.setattr(
        acceptance.showcase, "build", lambda *_a, **_kw: pytest.fail("Incomplete lab")
    )
    assert acceptance.main() == 2
    (report,) = tmp_path.glob("reports/acceptance/*/acceptance.json")
    data = json.loads(report.read_bytes())
    assert data["exit"] == 2 and len(data["live"]) == 8
    assert data["live"]["check"] == 1 and data["live"]["traffic-onion"] == 2
    assert data["stage"] == (
        "замеры с ограничениями ресурсов" if interrupted else "не прошли check, traffic-onion"
    )
    output = capsys.readouterr()
    assert "private marker" not in output.out + output.err + report.read_text()
    assert "не прошли check, traffic-onion" in (output.err if interrupted else output.out)


@pytest.mark.parametrize("args", [[], ["--diagnose"], ["--diagnose", "--isolated"]])
def test_diagnosis_is_explicit_and_never_uses_permanent_bindings(monkeypatch, args):
    calls = []
    monkeypatch.setattr("sys.argv", ["traffic", *args])

    def execute(task, *, measure):
        assert measure
        calls.append("isolated")
        return task()

    monkeypatch.setattr(isolated, "execute", execute)

    def run():
        return isolated.benchmark(lambda: 1, measure=True, diagnostic=lambda: 0)

    if args == ["--diagnose"]:
        with pytest.raises(SystemExit) as exc:
            run()
        assert exc.value.code == 2 and not calls
    else:
        assert run() == (0 if args else 1)
        assert calls == (["isolated"] if args else [])


def test_transport_only_does_not_start_or_stop_a_second_shop(tmp_path, monkeypatch):
    lab = isolated.Lab(tmp_path, transport_only=True)
    calls = []

    def inspect(argv, **kwargs):
        calls.append(tuple(argv))
        if argv[1] == "context":
            return SimpleNamespace(stdout="unix:///local")
        if argv[1] == "version":
            return SimpleNamespace(stdout="28.1.0")
        if argv[1:3] == ["image", "inspect"]:
            return SimpleNamespace(returncode=1)
        assert tuple(argv[-2:]) in (("build", "shop"), ("build", "transport"))

    monkeypatch.setattr(isolated, "run", inspect)
    monkeypatch.setattr(lab, "command", lambda *_: ["docker", "compose", "-p", lab.project])
    for tor, measure in ((False, False), (True, True)):
        with pytest.raises(ValueError):
            lab.start(tor=tor, measure=measure)
    assert not calls
    lab.start(tor=True, measure=False)
    assert lab.built == {"transport", "shop"} and not lab.ports
    lab.stop()
    assert [row[-1] for row in calls if "build" in row] == ["shop", "transport"]
    assert not any(set(call) & {"up", "down", "port"} for call in calls)
