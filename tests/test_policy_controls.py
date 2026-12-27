"""Non-executable policy revisions, explicit CI decisions and transport parity."""

import json
from email.message import Message
from pathlib import Path
from shutil import copytree

import pytest

from examples.myshop.live.check_shop import measure_header
from panicless import __main__ as cli
from panicless.controls import Controls, gate
from panicless.history import check_release
from panicless.report import render_report

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
POLICY = ROOT / "packages/shop-safety/package.json"
PACKAGE = ROOT / "packages/export-access/package.json"


def setup(tmp, tls=False):
    project = json.loads((SHOP / "project.json").read_bytes())
    policy = json.loads(POLICY.read_bytes())
    policy["rules"] = policy["rules"][:2]
    if tls:
        policy["rules"].append({"kind": "public-tls", "id": "tls"})
    (tmp / "project.json").write_text(
        json.dumps(
            project
            | {
                "policy_id": policy["id"],
                "public_tls_required": tls,
            }
        )
    )
    (tmp / "policy.json").write_text(json.dumps(policy))
    for release in ("A", "B"):
        copytree(SHOP / release, tmp / release)
    return policy


def ingest(tmp, build="A"):
    return check_release(
        project=tmp / "project.json", package=PACKAGE, release=tmp / build, state=tmp / "data"
    )


def emit(tmp, *, web=2, onion=2, tls=None, folder="A"):
    manifest = json.loads((tmp / folder / "release.json").read_bytes())
    signals = {k: manifest[k] for k in ("project", "environment", "deployment", "build")}
    signals["profiles"] = {
        key: {"nosniff": {"account": {"hits": value, "total": 2}}}
        for key, value in (("web", web), ("onion", onion))
        if value is not None
    }
    if tls is not None:
        signals["profiles"]["web"]["public_tls"] = tls
    (tmp / folder / "signals.json").write_text(json.dumps(signals))
    return signals


def test_supplement_never_uses_changed_policy_or_combines_two_ingresses(tmp_path):
    policy = setup(tmp_path)
    first = ingest(tmp_path)
    assert gate(first) == 2 and first["revision"] == 1
    emit(tmp_path, onion=None)
    second = ingest(tmp_path)
    assert gate(second) == 2 and second["revision"] == 2
    assert ingest(tmp_path) == second
    new = policy | {"version": "1.1.0", "rules": policy["rules"][:1]}
    (tmp_path / "policy.json").write_text(json.dumps(new))
    with pytest.raises(ValueError):
        ingest(tmp_path)
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    emit(tmp_path, web=None, onion=1)
    final = ingest(tmp_path)
    assert gate(final) == 1 and final["revision"] == 3
    assert final["controls"]["version"] == "1.0.0"
    assert final["controls"]["results"][-1]["status"] == "violation"
    assert "Не пройдены проверки выпуска" in render_report(final)
    emit(tmp_path)
    with pytest.raises(ValueError):
        ingest(tmp_path)
    next_report = ingest(tmp_path, "B")
    assert next_report["controls"]["version"] == "1.0.0" and gate(next_report) == 1


@pytest.mark.parametrize("tls, expected", [(None, 2), (False, 1), (True, 0)])
def test_public_tls_rule_never_blames_the_private_transport(tmp_path, tls, expected):
    setup(tmp_path, tls=True)
    signals = emit(tmp_path, tls=tls)
    report = ingest(tmp_path)
    assert gate(report) == expected
    assert report["controls"]["results"][-1]["status"] == "not_applicable"
    assert report["transport"]["onion"]["public_tls"] == "not_applicable"
    signals["profiles"]["onion"]["public_tls"] = True
    (tmp_path / "A/signals.json").write_text(json.dumps(signals))
    with pytest.raises(ValueError):
        ingest(tmp_path)


def test_same_version_cannot_silently_change_between_deployments(tmp_path):
    policy = setup(tmp_path)
    emit(tmp_path)
    first = ingest(tmp_path)
    assert gate(first) == 0
    original = json.dumps(policy)
    policy["rules"][1]["minimum"] = 1
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    with pytest.raises(ValueError):
        ingest(tmp_path, "B")
    (tmp_path / "policy.json").write_text(original)
    assert ingest(tmp_path) == first


@pytest.mark.parametrize("fault", ["url", "shell", "duplicate", "version", "profile", "id"])
def test_no_executable_or_inapplicable_extensions(tmp_path, fault):
    policy = setup(tmp_path)
    if fault == "duplicate":
        policy["rules"].append(policy["rules"][1])
    elif fault == "profile":
        policy["profiles"] = ["web"]
    elif fault in ("id", "version"):
        policy[fault] = "unknown"
    else:
        policy["rules"][0][fault] = "private-example"
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    with pytest.raises(ValueError):
        Controls.load(tmp_path / "policy.json", "shop-safety", ["web", "onion"])


def test_mixed_or_duplicate_header_does_not_count():
    headers = Message()
    observed = {}
    for value in (None, "nosniff", "nosniff", "other"):
        if value:
            headers.add_header("X-Content-Type-Options", value)
        measure_header(observed, "sample", type("Response", (), {"headers": headers}))
    assert observed == {"sample": {"hits": 1, "total": 4}}


def test_gate_is_opt_in_and_cannot_pass_a_stale_deployment(tmp_path, monkeypatch, capsys):
    setup(tmp_path)
    args = [
        "panicless",
        "check",
        "--project",
        str(tmp_path),
        "--out",
        str(tmp_path / "out"),
        "--state",
        str(tmp_path / "data"),
        "--release",
    ]
    for build, strict, expected in [
        ("A", False, 0),
        ("A", True, 2),
        ("B", False, 0),
        ("B", True, 1),
        ("A", True, 2),
    ]:
        argv = args + [str(tmp_path / build)] + (["--gate"] if strict else [])
        monkeypatch.setattr("sys.argv", argv)
        assert cli.main() == expected
        saved = json.loads((tmp_path / "out/report.json").read_text())
        assert saved == json.loads(capsys.readouterr().out)
