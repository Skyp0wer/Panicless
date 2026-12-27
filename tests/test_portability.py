"""M02: one access-policy package, two local bindings, two independent inputs."""

import json
from copy import deepcopy
from functools import partial
from pathlib import Path
from shutil import copyfile

import pytest

from panicless.history import check_release

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/export-access/package.json"


def events(directory):
    return [json.loads(line) for line in (directory / "checks.jsonl").read_bytes().splitlines()]


def variant(source, directory, rows):
    directory.mkdir()
    copyfile(source / "release.json", directory / "release.json")
    (directory / "checks.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    return directory


def scenario_b(example, ingress, scenario):
    rows = events(example / "B")
    # The demo omits the onion manager. Complete both inputs, then vary only one.
    manager = deepcopy(next(row for row in rows if row["data"]["case"] == "with_permission"))
    manager["id"] = "run-184-attempt-1-case-10"
    manager["data"].update(ingress="onion", evidence_ref="ci:run-184:attempt-1:case-10")
    rows.append(manager)
    for row in rows:
        if row["data"]["case"] == "without_permission":
            row["data"].update(outcome="passed", observed_decision="deny")

    selected = {row["data"]["case"]: row for row in rows if row["data"]["ingress"] == ingress}
    viewer = selected["without_permission"]
    allowed = selected["with_permission"]
    if scenario in {"unexpected_allow", "violation_and_missing", "duplicate", "late_success"}:
        viewer["data"].update(outcome="failed", observed_decision="allow")
    if scenario == "deny_both":
        allowed["data"].update(outcome="failed", observed_decision="deny")
    if scenario == "skipped":
        allowed["data"].update(outcome="skipped", observed_decision=None)
    if scenario == "violation_and_missing":
        rows.remove(allowed)
    if scenario in {"failed", "error"}:
        viewer["data"]["outcome"] = scenario
        del viewer["data"]["observed_decision"]
    return rows, viewer


@pytest.mark.parametrize(
    ("project", "test_ids"),
    [
        ("myshop", ("orders.export.viewer", "orders.export.manager")),
        ("booking", ("booking.export.viewer", "booking.export.operator")),
    ],
)
@pytest.mark.parametrize("ingress", ["web", "onion"])
@pytest.mark.parametrize(
    ("scenario", "viewer_status", "allowed_status"),
    [
        ("expected", "passed", "passed"),
        ("unexpected_allow", "violation", "passed"),
        ("deny_both", "passed", "violation"),
        ("skipped", "passed", "insufficient_data"),
        ("violation_and_missing", "violation", "insufficient_data"),
        ("failed", "insufficient_data", "passed"),
        ("error", "check_error", "passed"),
        ("duplicate", "violation", "passed"),
        ("late_success", "violation", "passed"),
    ],
)
def test_export_access(
    tmp_path, project, test_ids, ingress, scenario, viewer_status, allowed_status
):
    example = ROOT / "examples" / project
    config = example / "project.json"
    check = partial(check_release, project=config, package=PACKAGE, state=tmp_path / "state")
    baseline = example / "A"
    if scenario == "late_success":
        early = [
            row
            for row in events(baseline)
            if row["data"]["ingress"] != ingress or row["data"]["case"] != "without_permission"
        ]
        baseline = variant(baseline, tmp_path / "partial-A", early)
    initial = check(release=baseline)
    assert initial["passed"] == (3 if scenario == "late_success" else 4)

    rows, viewer = scenario_b(example, ingress, scenario)
    report = check(release=variant(example / "B", tmp_path / "B", rows))
    assert report["project"] == project and report["previous_build"] == "build-183"
    checks = {(row["ingress"], row["test_id"]): row for row in report["checks"]}
    assert len(report["checks"]) == len(checks) == 4
    other = "onion" if ingress == "web" else "web"
    assert all(checks[other, test]["status"] == "passed" for test in test_ids)
    statuses = viewer_status, allowed_status
    for test_id, status in zip(test_ids, statuses, strict=True):
        result = checks[ingress, test_id]
        assert result["status"] == status
        if status == "violation":
            assert result["evidence_ref"]
            assert result["expected_decision"] != result["observed_decision"]
        if status in {"insufficient_data", "check_error"}:
            assert result["observed_decision"] is None
    if scenario == "failed":
        assert checks[ingress, test_ids[0]]["outcome"] == "failed"
    violations = statuses.count("violation")
    assert report["violations"] == violations
    assert sum(e["closed_in"] is None for e in report["episodes"]) == violations
    if scenario == "duplicate":
        replay = variant(example / "B", tmp_path / "replay", [*rows, viewer])
        assert check(release=replay) == report
    if scenario == "late_success":
        assert check(release=example / "A") == report
