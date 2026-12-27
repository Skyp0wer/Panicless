"""Public CLI and post-deploy runner. No network activity is needed."""

import json
import os
import subprocess
import sys
from pathlib import Path
from shutil import copyfile, copytree

import pytest

from panicless import __main__ as command

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
PACKAGE = ROOT / "packages/export-access/package.json"


def args(tmp, name):
    return [
        "check",
        "--project",
        str(SHOP),
        "--release",
        str(SHOP / name),
        "--out",
        str(tmp / "out"),
        "--state",
        str(tmp / "state"),
    ]


def test_bundled_package_is_not_chosen_by_working_directory(tmp_path):
    bogus = tmp_path / "packages/export-access/package.json"
    bogus.parent.mkdir(parents=True)
    bogus.write_text('{"unexpected":"private-example"}')
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    run = subprocess.run(
        [sys.executable, "-B", "-m", "panicless", *args(tmp_path, "A")],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        timeout=10,
    )
    assert run.returncode == 0
    assert json.loads(run.stdout)["passed"] == 4
    assert (tmp_path / "out/report.html").exists()


def test_manual_package_update_and_invalid_manifest_leave_previous_report(tmp_path, monkeypatch):
    def execute(argv):
        monkeypatch.setattr(sys, "argv", ["panicless", *argv])
        return command.main()

    path = tmp_path / "package.json"
    copyfile(PACKAGE, path)
    assert execute(args(tmp_path, "A")) == 0
    assert execute([*args(tmp_path, "B"), "--package", str(path)]) == 0
    json_file = tmp_path / "out/report.json"
    html = tmp_path / "out/report.html"
    reference = (json_file.read_bytes(), html.read_bytes())
    # Invalid IP-dependent requirements must fail before importing anything.
    obj = json.loads(path.read_bytes())
    obj["required_fields"].append("client_ip")
    path.write_text(json.dumps(obj))
    assert execute([*args(tmp_path, "C"), "--package", str(path)]) == 2
    assert reference == (json_file.read_bytes(), html.read_bytes())
    broken = copytree(SHOP / "C", tmp_path / "bad")
    (broken / "release.json").write_text("not a manifest")
    argv = args(tmp_path, "C")
    argv[argv.index(str(SHOP / "C"))] = str(broken)
    assert execute(argv) == 2
    assert reference == (json_file.read_bytes(), html.read_bytes())
    assert execute(args(tmp_path, "C")) == 0
    report = json.loads(json_file.read_bytes())
    assert report["previous_build"] == "build-184" and report["revision"] == 1


@pytest.mark.parametrize("flag", ["--notify-web", "--dispatch", "--retry-dispatch"])
def test_removed_network_options_cannot_silently_run(tmp_path, monkeypatch, capsys, flag):
    monkeypatch.setattr(sys, "argv", ["panicless", *args(tmp_path, "A"), flag])
    with pytest.raises(SystemExit) as exc:
        command.main()
    assert exc.value.code == 2 and flag in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("exit_code", [0, 1, 7])
def test_after_deploy_preserves_test_failure_and_report(tmp_path, exit_code):
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    run = subprocess.run(
        ["sh", ROOT / "examples/ci/after_deploy.sh", str(exit_code), *args(tmp_path, "B")[1:]],
        cwd=ROOT,
        env={**env, "PYTHON": sys.executable},
        capture_output=True,
        timeout=10,
    )
    assert run.returncode == exit_code
    assert run.stdout == b"PANICLESS_STATUS=violation\n"
    assert json.loads((tmp_path / "out/report.json").read_bytes())["violations"] == 1
    assert (tmp_path / "out/report.html").exists()


def test_onion_only_revision_stays_local_and_replays_cleanly(tmp_path, monkeypatch, capsys):
    for name in ("A", "B", "C", "C-late", "C"):
        monkeypatch.setattr(sys, "argv", ["panicless", *args(tmp_path, name)])
        assert command.main() == 0
    assert not capsys.readouterr().err
    current = json.loads((tmp_path / "out/report.json").read_bytes())
    assert current["passed"] == 4 and current["revision"] == 2
    assert not list(tmp_path.rglob("notifications.sqlite3"))


def test_ci_status_is_single_fixed_field_without_identifiers(tmp_path, monkeypatch, capsys):
    for name, result, code in [
        ("A", "passed", 0),
        ("B", "violation", 1),
        ("A", "stale", 2),
        ("C", "incomplete", 2),
        ("C-late", "passed", 0),
    ]:
        argv = ["panicless", *args(tmp_path, name), "--format", "dotenv", "--gate"]
        monkeypatch.setattr(sys, "argv", argv)
        assert command.main() == code
        assert capsys.readouterr().out == f"PANICLESS_STATUS={result}\n"
        assert (tmp_path / "out/report.html").is_file()
    monkeypatch.setattr(
        sys, "argv", ["panicless", *args(tmp_path, "missing"), "--format", "dotenv"]
    )
    assert command.main() in (2, 3) and not capsys.readouterr().out
