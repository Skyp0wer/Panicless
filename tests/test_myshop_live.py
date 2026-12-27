"""Contract between the local HTTP suite, application evidence and Panicless."""

import json
from uuid import uuid4

import pytest

from examples.myshop.live.runner import import_release, parse_result, verify_demo


def result(build, ingress, *, broken=False):
    checks = []
    for role in ("viewer", "manager"):
        allowed = role == "manager" or broken
        record = {"role": role, "decision": "allow" if allowed else "deny", "id": uuid4().hex}
        checks.append(
            {
                **record,
                "status": 200 if allowed else 403,
                "audit": {**record, "build": build, "ingress": ingress},
            }
        )
    return {"build": build, "ingress": ingress, "checks": checks}


@pytest.mark.parametrize("problem", ["audit", "status", "role", "exit", "build", "secret"])
def test_untrusted_fields_never_enter_reports(problem):
    data = result("C", "web")
    if problem == "audit":
        data["checks"][0]["audit"]["role"] = "manager"
    elif problem == "status":
        data["checks"][0]["status"] = 200
    elif problem == "role":
        data["checks"].reverse()
    elif problem == "secret":
        data["checks"][0]["audit"]["cookie"] = "private-example"
    elif problem == "build":
        data["build"] = "B"
    with pytest.raises(ValueError):
        parse_result("C", "web", int(problem == "exit"), json.dumps(data))


def test_demo_uses_fresh_evidence_and_preserves_failed_exit(tmp_path):
    actual = {}
    for build in "ABC":
        probes = []
        for ingress in ("web", "onion"):
            failed = build == "B" and ingress == "web"
            data = result(build, ingress, broken=failed)
            probes.append(parse_result(build, ingress, int(failed), json.dumps(data)))
        actual[build] = import_release(tmp_path, build, probes, demo=True)
    verify_demo(actual)
    assert actual["B"]["app_exit"] == 1
    assert actual["B"]["report"]["checks"][0]["junit_outcome"] == "failed"
    assert actual["C"]["report"]["missing"] == 1
    assert actual["C"]["complete"]["revision"] == 2
    assert actual["C"]["complete"]["episodes"][0]["closed_in"] == "release-185"
    evidence = (tmp_path / "B" / "audit.jsonl").read_text()
    assert len(evidence.splitlines()) == 4
    assert len((tmp_path / "B" / "checks.jsonl").read_text().splitlines()) == 3
    for change in actual["B"]["report"]["checks"]:
        if ref := change.get("evidence_ref"):
            assert ref.split(":")[-1] in evidence


def test_single_live_check_does_not_invent_onion(tmp_path):
    data = result("C", "web")
    record = parse_result("C", "web", 0, json.dumps(data))
    summary = import_release(tmp_path, "C", [record], demo=False)
    report = summary["report"]
    assert report["expected"] == report["passed"] == 2
    assert report["previous_build"] is None
    assert all(check["ingress"] == "web" for check in report["checks"])
    assert report["waf"] == "insufficient_data"


def test_real_transport_partial_failure_keeps_other_ingress_visible(tmp_path):
    web = parse_result("C", "web", 0, json.dumps(result("C", "web")))
    status = import_release(tmp_path, "C", [web], demo=False, profiles=["web", "onion"])
    assert status["app_exit"] == 2
    report = status["report"]
    assert report["passed"] == 2 and report["missing"] == 2
    assert report["transport"]["web"]["status"] == "passed"
    assert report["transport"]["onion"]["status"] == "unavailable"
    assert all(
        c["status"] == "insufficient_data" for c in report["checks"] if c["ingress"] == "onion"
    )


def test_onion_only_does_not_invent_web_or_delay_a_result(tmp_path):
    onion = parse_result("C", "onion", 0, json.dumps(result("C", "onion")))
    item = import_release(tmp_path, "C", [onion], demo=False, profiles=["onion"])
    report = item["report"]
    assert set(report["transport"]) == {"onion"}
    assert report["transport"]["onion"]["route"] == "isolated-tor"
    assert report["passed"] == 2 and report["expected"] == 2
    assert "complete" not in item
    assert "изолированной сети Tor" in (tmp_path / "C/report.html").read_text()


def test_combined_measured_profiles_are_not_a_simulation(tmp_path):
    probes = [
        parse_result("C", ingress, 0, json.dumps(result("C", ingress)))
        for ingress in ("web", "onion")
    ]
    item = import_release(tmp_path, "C", probes, demo=False, profiles=["web", "onion"])
    assert item["app_exit"] == 0 and item["report"]["passed"] == 4
    http = json.loads((tmp_path / "C/http.json").read_bytes())
    assert http["onion_simulated"] is False
    assert item["report"]["revision"] == 1
    assert not (tmp_path / "C-late").exists()


def test_demo_missing_onion_produces_a_partial_report_without_traceback(
    tmp_path, monkeypatch, capsys
):
    from examples.myshop.live import __main__ as command

    def missing_onion(build, ingress):
        if ingress == "onion":
            raise ValueError("private-example")
        failed = build == "B"
        data = result(build, ingress, broken=failed)
        return parse_result(build, ingress, int(failed), json.dumps(data))

    monkeypatch.setattr(command, "ROOT", tmp_path)
    monkeypatch.setattr(command, "probe", missing_onion)
    monkeypatch.setattr(command, "measure_controls", lambda: None)
    monkeypatch.setattr("sys.argv", ["myshop", "demo"])
    assert command.main() == 2
    (snapshot,) = tmp_path.glob("reports/myshop/*/summary.json")
    saved = json.loads(snapshot.read_bytes())
    assert saved["B"]["report"]["violations"] == 1
    assert saved["C"]["report"]["passed"] == saved["C"]["report"]["missing"] == 2
    assert "complete" not in saved["C"]
    assert "private-example" not in capsys.readouterr().err
