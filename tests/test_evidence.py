import json
from pathlib import Path
from shutil import copytree

import pytest

from panicless import compare_releases

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/export-access/package.json"


@pytest.fixture
def shop(tmp_path):
    return copytree(ROOT / "examples/myshop", tmp_path / "myshop")


def compare(shop):
    return compare_releases(
        project=shop / "project.json", package=PACKAGE, previous=shop / "A", current=shop / "B"
    )


@pytest.fixture
def rows(shop):
    return list(map(json.loads, (shop / "B/checks.jsonl").read_bytes().splitlines()))


def write_events(shop, rows, release="B"):
    (shop / release / "checks.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def test_same_event_id_accepts_only_identical_replays(shop, rows):
    write_events(shop, [*rows, rows[0]])
    assert compare(shop) == json.loads((ROOT / "tests/expected/myshop-B.json").read_bytes())
    write_events(shop, [*rows, {**rows[0], "time": "2026-12-26T11:33:00Z"}])
    with pytest.raises(ValueError):
        compare(shop)


@pytest.mark.parametrize(
    ("file", "old", "new"),
    [
        ("project.json", '"web"', '"unknown"'),
        ("B/checks.jsonl", "build-184", "build-183"),
        ("B/checks.jsonl", "orders.export.viewer", "orders.export.guest"),
        ("B/checks.jsonl", "urn:example:myshop:ci", "urn:example:other:ci"),
    ],
)
def test_invalid_profile_build_or_source(shop, file, old, new):
    path = shop / file
    path.write_text(path.read_text().replace(old, new, 1))
    with pytest.raises(ValueError):
        compare(shop)


def test_failed_without_decision_cannot_prove_a_violation(shop, rows):
    del rows[0]["data"]["observed_decision"]
    write_events(shop, rows)
    report = compare(shop)
    assert report["violations"] == 0 and report["missing"] == 2
    assert report["changes"][0]["status"] == "insufficient_data"


@pytest.mark.parametrize("profile", ["web", "onion"])
def test_single_profile(shop, profile):
    for path in (shop / "project.json", shop / "A/release.json", shop / "B/release.json"):
        path.write_text(json.dumps({**json.loads(path.read_bytes()), "profiles": [profile]}))
    for release in ("A", "B"):
        events = map(json.loads, (shop / release / "checks.jsonl").read_bytes().splitlines())
        write_events(shop, [r for r in events if r["data"]["ingress"] == profile], release)
    report = compare(shop)
    assert report["expected"] == 2
    assert report["observed"] == (2 if profile == "web" else 1)
    assert [row["ingress"] for row in report["changes"]] == [profile]


def test_correcting_web_leaves_onion_missing(shop, rows):
    rows[0]["data"].update(outcome="passed", observed_decision="deny")
    write_events(shop, rows)
    report = compare(shop)
    assert report["violations"] == 0 and report["missing"] == 1
    assert [row["ingress"] for row in report["changes"]] == ["onion"]


def test_recovery_is_a_change_even_if_current_release_passes(shop, rows):
    before = [json.loads(line) for line in (shop / "A/checks.jsonl").read_bytes().splitlines()]
    before[1]["data"].update(outcome="failed", observed_decision="deny")
    write_events(shop, before, release="A")

    rows[0]["data"].update(outcome="passed", observed_decision="deny")
    # The same app test runs independently on both inputs.
    missing = {
        **rows[1],
        "id": "run-184-attempt-1-case-10",
        "data": {
            **rows[1]["data"],
            "ingress": "onion",
            "evidence_ref": "ci:run-184:attempt-1:case-10",
        },
    }
    write_events(shop, [*rows, missing])
    report = compare(shop)
    assert report["passed"] == report["observed"] == 4
    assert report["violations"] == report["missing"] == 0
    assert report["changes"] == [
        {
            "ingress": "web",
            "test_id": "orders.export.manager",
            "status": "passed",
            "expected_decision": "allow",
            "observed_decision": "allow",
            "evidence_ref": "ci:run-184:attempt-1:case-08",
        }
    ]


def test_reused_event_id_across_deployments_is_a_conflict(shop, rows):
    first = json.loads((shop / "A/checks.jsonl").read_bytes().splitlines()[0])
    rows[0]["id"] = first["id"]
    write_events(shop, rows)
    with pytest.raises(ValueError):
        compare(shop)


@pytest.mark.parametrize("profile", ["web", "onion"])
def test_xml_cannot_silently_change_a_disabled_profile(shop, profile):
    for path in (shop / "project.json", shop / "A/release.json", shop / "B/release.json"):
        path.write_text(json.dumps({**json.loads(path.read_bytes()), "profiles": [profile]}))
    for release in ("A", "B"):
        (shop / release / "checks.jsonl").write_text("")
    other = "onion" if profile == "web" else "web"
    (shop / "B" / f"junit-{other}.xml").write_text("<testsuite/>")
    with pytest.raises(ValueError):
        compare(shop)


@pytest.mark.parametrize("field,value", [("attempt", 2), ("run_id", "another-run")])
def test_one_attempt_per_profile(shop, rows, field, value):
    rows[1]["data"][field] = value
    write_events(shop, rows)
    with pytest.raises(ValueError):
        compare(shop)
    rows[0]["data"][field] = value
    write_events(shop, rows)
    assert compare(shop)["violations"] == 1


@pytest.mark.parametrize("token", ["NaN", "-Infinity", "Infinity", "1e309", "-1e88888"])
def test_all_evidence_must_be_finite(token):
    from panicless.inputs import unique_json

    with pytest.raises(ValueError):
        unique_json('{"outer":[{"value":' + token + "}]}")
    assert unique_json('{"outer":[{"value":1.5e3}]}') == {"outer": [{"value": 1500.0}]}
