"""Both the live shop counter and an independently recorded proxy decision are required."""

import json
from uuid import uuid4

import pytest

from examples.myshop.live.gateway import match_controls


def observations():
    operations, records = [], []
    for status, policy, decision, start, end in [
        (200, "shop-v1", "allow", 0, 1),
        (403, "shop-control-v1", "deny", 1, 1),
        (200, "shop-v1", "allow", 1, 2),
    ]:
        key = uuid4().hex
        operations.append({"id": key, "status": status, "before": start, "after": end})
        records.append(
            {
                "id": key,
                "status": status,
                "policy": policy,
                "decision": decision,
                "upstream": "200" if status == 200 else "",
            }
        )
    return operations, records


def join(operations, records):
    return match_controls(json.dumps(operations), "\n".join(map(json.dumps, records)))


def test_matching_ignores_unrelated_past_operations():
    operations, records = observations()
    controls = join(operations, [*observations()[1], *records])
    assert [c["decision"] for c in controls] == ["allow", "deny", "allow"]
    assert controls[1]["before"] == controls[1]["after"] == 1


@pytest.mark.parametrize(
    "bad", ["missing", "duplicate", "app_denial", "status", "secret", "wrong_id", "malformed_id"]
)
def test_waf_evidence_requires_a_single_correlated_record(bad):
    operations, records = observations()
    if bad == "missing":
        records.pop(1)
    if bad == "duplicate":
        records.append(records[1])
    if bad == "app_denial":
        records[1]["upstream"] = "403"
    if bad == "status":
        records[1]["status"] = 200
    if bad == "secret":
        records[1]["cookie"] = "private-example"
    if bad == "malformed_id":
        records[1]["id"] = [operations[1]["id"]]
    if bad == "wrong_id":
        records[1]["id"] = uuid4().hex
    with pytest.raises(ValueError):
        join(operations, records)


def test_unavailable_waf_log_does_not_hide_a_shop_violation(tmp_path, monkeypatch):
    from examples.myshop.live import __main__ as command
    from examples.myshop.live.runner import parse_result

    checks = []
    for role in ("viewer", "manager"):
        row = {"id": uuid4().hex, "role": role, "decision": "allow"}
        checks.append({**row, "status": 200, "audit": {**row, "build": "C", "ingress": "web"}})
    result = parse_result(
        "C", "web", 1, json.dumps({"build": "C", "ingress": "web", "checks": checks})
    )

    def fail_log():
        raise ValueError("private-example")

    monkeypatch.setattr(command, "ROOT", tmp_path)
    monkeypatch.setattr(command, "probe", lambda build, ingress: result)
    monkeypatch.setattr(command, "measure_controls", fail_log)
    monkeypatch.setattr("sys.argv", ["myshop", "check"])
    assert command.main() != 0
    (report,) = tmp_path.glob("reports/myshop/*/C/report.json")
    saved = json.loads(report.read_bytes())
    assert saved["waf"] == "insufficient_data"
    assert saved["violations"] == 1 and saved["episodes"][0]["closed_in"] is None
    assert "private-example" not in (report.parent / "report.html").read_text()


@pytest.mark.parametrize("lost", ["web", "onion"])
def test_combined_run_retains_only_the_available_evidence(tmp_path, monkeypatch, lost):
    from examples.myshop.live import __main__ as command
    from examples.myshop.live.runner import parse_result

    def probe(build, ingress):
        if ingress == lost:
            raise OSError("private-example")
        checks = []
        for role, status in (("viewer", 403), ("manager", 200)):
            decision = "allow" if status == 200 else "deny"
            row = {"id": uuid4().hex, "role": role, "decision": decision}
            checks.append(
                {**row, "status": status, "audit": {**row, "build": build, "ingress": ingress}}
            )
        body = {"build": build, "ingress": ingress, "checks": checks}
        return parse_result(build, ingress, 0, json.dumps(body))

    monkeypatch.setattr(command, "probe", probe)
    monkeypatch.setattr(command, "measure_controls", lambda: join(*observations()))
    monkeypatch.setattr(
        command, "run_private_lab", lambda: (probe("C", "onion"), join(*observations()))
    )
    assert command.run("both", tmp_path / "both") == 2
    saved = json.loads((tmp_path / "both/C/report.json").read_bytes())
    kept = "onion" if lost == "web" else "web"
    assert saved["waf"] == "partial" and set(saved["waf_by_ingress"]) == {kept}
    assert saved["passed"] == saved["missing"] == 2
    assert saved["transport"][lost]["status"] == "unavailable"
    assert saved["transport"][kept]["status"] == "passed"
    assert "private-example" not in (tmp_path / "both/C/report.html").read_text()


@pytest.mark.parametrize("reason", ["pace", "latency", "both"])
def test_partial_onion_recovery_keeps_shop_and_waf_checks(tmp_path, monkeypatch, capsys, reason):
    """Only simulate the disposable command. Exercise the real evidence and CLI paths."""
    from types import SimpleNamespace

    from examples.myshop.live import __main__ as command
    from examples.myshop.live import private_lab

    operations, records = observations()
    failure = dict(
        stage="recognition",
        cause="timing",
        groups=13,
        timing=dict(pace=0, latency=0, both=0) | {reason: 6},
    )
    shop = dict(build="C", ingress="onion")
    checks = []
    for role, verdict, status in [("viewer", "deny", 403), ("manager", "allow", 200)]:
        row = dict(role=role, decision=verdict, id=uuid4().hex)
        checks.append(row | dict(audit=row | shop, status=status))
    result = dict(application=shop | dict(checks=checks), measurements=operations, traffic=failure)
    executions = []

    def invoke(args, **kw):
        if "transport" in args:
            executions.append("traffic")
            data = json.dumps(result)
        elif "exec" in args:
            executions.append("waf")
            data = "\n".join(map(json.dumps, records))
        else:
            executions.append("stop" if "down" in args else "start")
            data = ""
        return SimpleNamespace(returncode=0, stdout=data)

    monkeypatch.setattr(private_lab.subprocess, "run", invoke)
    target = tmp_path / "local"
    assert command.run("traffic-onion", target) == 2
    assert executions == ["start", "traffic", "waf", "stop"]
    assert json.loads((target / "incomplete.json").read_bytes()) == failure
    assert not list(target.glob("onion-traffic.*"))
    summary = json.loads((target / "C/report.json").read_bytes())
    assert summary["passed"] == 2 and not summary["missing"] and not summary["violations"]
    assert summary["transport"]["onion"]["status"] == "passed"
    text = capsys.readouterr().out
    assert "recognition · timing · групп 13" in text
    assert {"pace": "темп запросов, — 6", "latency": "(p90) — 6", "both": "Оба показателя — 6"}[
        reason
    ] in text
    assert all(x["id"] not in text for x in operations + checks)
