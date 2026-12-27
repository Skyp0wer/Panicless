"""M04: scope boundaries, rollback and recurrence in a shared history."""

import json
from pathlib import Path

import pytest

from panicless import history

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
BOOKING = ROOT / "examples/booking"


def check(tmp_path, release, project=SHOP):
    return history.check_release(
        project=project / "project.json",
        package=ROOT / "packages/export-access/package.json",
        release=release,
        state=tmp_path / "state",
    )


@pytest.fixture
def incident(tmp_path):
    check(tmp_path, SHOP / "A")
    (episode,) = check(tmp_path, SHOP / "B")["episodes"]
    assert episode["closed_in"] is None
    return episode


@pytest.mark.parametrize("scope", ["booking", "production"])
def test_scopes_with_identical_release_ids_are_independent(tmp_path, incident, scope):
    other = BOOKING
    if scope == "production":
        other = tmp_path / "production"
        for name in (
            "project.json",
            "A/release.json",
            "A/checks.jsonl",
            "B/release.json",
            "B/checks.jsonl",
        ):
            path = other / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text((SHOP / name).read_text().replace('"staging"', '"production"'))

    first = check(tmp_path, other / "A", other)
    assert first["previous_build"] is None and not first["episodes"]
    second = check(tmp_path, other / "B", other)
    assert len(second["episodes"]) == 1 and second["episodes"][0]["closed_in"] is None
    assert check(tmp_path, SHOP / "B")["episodes"] == [incident]
    assert check(tmp_path, SHOP / "C")["episodes"][0]["closed_in"] == "release-185"
    assert check(tmp_path, other / "B", other) == second


def deploy_again(tmp_path, source, build):
    directory = tmp_path / "D"
    directory.mkdir()
    manifest = json.loads((source / "release.json").read_bytes())
    manifest.update(sequence=186, deployment="release-186", build=build)
    (directory / "release.json").write_text(json.dumps(manifest))
    with (directory / "checks.jsonl").open("w") as stream:
        for index, line in enumerate((source / "checks.jsonl").read_bytes().splitlines()):
            event = json.loads(line)
            event.update(id=f"run-186-case-{index}", time="2026-12-27T11:32:00Z")
            event["data"].update(
                deployment="release-186",
                build=build,
                run_id="run-186",
                evidence_ref=f"ci:run-186:attempt-1:case-{index}",
            )
            print(json.dumps(event), file=stream)
    return check(tmp_path, directory)


def test_rollback_restores_service_without_closing_defect(tmp_path, incident):
    report = deploy_again(tmp_path, SHOP / "A", "build-183")
    assert report["deployment"] == "release-186" and report["passed"] == 4
    assert report["rollback_to"] == "release-183"
    (episode,) = report["episodes"]
    assert episode["id"] == incident["id"] and episode["closed_in"] is None


def test_recurrence_after_fix_has_its_own_linked_episode(tmp_path, incident):
    check(tmp_path, SHOP / "C")
    report = deploy_again(tmp_path, SHOP / "B", "build-186")
    first, second = report["episodes"]
    assert first["id"] == incident["id"] and first["closed_in"] == "release-185"
    assert second["id"] != first["id"] and second["previous_id"] == first["id"]
    assert second["opened_in"] == "release-186" and second["closed_in"] is None
