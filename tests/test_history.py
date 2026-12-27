"""The six imports from §25 must work across separate processes."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from shutil import copytree

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"


def cli(tmp_path, release, *, project=SHOP, code=0):
    run = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "panicless",
            "check",
            "--project",
            str(project),
            "--release",
            str(release),
            "--state",
            str(tmp_path / "state"),
            "--out",
            str(tmp_path / "reports"),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert run.returncode == code, run.stderr
    if code:
        assert not run.stdout
        return run.stderr
    report = json.loads(run.stdout)
    assert report == json.loads((tmp_path / "reports/report.json").read_bytes())
    return report


def test_six_imports_across_restarts(tmp_path):
    a = cli(tmp_path, SHOP / "A")
    assert a["previous_build"] is None and a["passed"] == 4 and not a["episodes"]

    b = cli(tmp_path, SHOP / "B")
    reference = json.loads((ROOT / "tests/expected/myshop-B.json").read_bytes())
    assert {k: b[k] for k in reference} == reference
    assert b["revision"] == 1
    (episode,) = b["episodes"]
    assert episode["opened_in"] == "release-184" and episode["closed_in"] is None

    assert cli(tmp_path, SHOP / "B") == b
    assert cli(tmp_path, SHOP / "A") == b

    c = cli(tmp_path, SHOP / "C")
    assert (c["revision"], c["passed"], c["violations"], c["missing"]) == (1, 3, 0, 1)
    assert len(c["episodes"]) == 1
    assert c["episodes"][0]["id"] == episode["id"]
    assert c["episodes"][0]["closed_in"] == "release-185"
    assert c["checks"][-1]["status"] == "insufficient_data"

    full = cli(tmp_path, SHOP / "C-late")
    assert full["deployment"] == c["deployment"]
    assert (full["revision"], full["passed"], full["missing"]) == (2, 4, 0)
    assert full["episodes"] == c["episodes"]
    with sqlite3.connect(tmp_path / "state/panicless.sqlite3") as db:
        for table, count in (("releases", 3), ("reports", 4), ("episodes", 1)):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == count


def test_conflict_after_valid_new_row_rolls_back_whole_batch(tmp_path):
    c = cli(tmp_path, SHOP / "C")
    bad = copytree(SHOP / "C-late", tmp_path / "bad")
    original = json.loads((SHOP / "C/checks.jsonl").read_text().splitlines()[0])
    original["data"]["observed_decision"] = "allow"
    with (bad / "checks.jsonl").open("a") as out:
        print(json.dumps(original), file=out)
    cli(tmp_path, bad, code=2)
    assert cli(tmp_path, SHOP / "C") == c


def test_non_writable_output_returns_technical_error(tmp_path):
    (tmp_path / "reports").write_text("do not overwrite")
    cli(tmp_path, SHOP / "A", code=3)
    assert (tmp_path / "reports").read_text() == "do not overwrite"


@pytest.mark.parametrize("filename", ["release.json", "checks.jsonl"])
def test_malformed_input_is_not_echoed(tmp_path, filename):
    broken = copytree(SHOP / "A", tmp_path / "broken")
    (broken / filename).write_text('{"private-example": "untrusted-marker"}')
    assert "untrusted-marker" not in cli(tmp_path, broken, code=2)


def test_late_junit_does_not_close_or_hide_an_incident(tmp_path):
    b = cli(tmp_path, SHOP / "B")
    late = copytree(SHOP / "C", tmp_path / "late")
    c = cli(tmp_path, late)
    assert c["episodes"][0]["closed_in"] == "release-185"
    xml = late / "junit-web.xml"
    xml.write_text(
        '<testsuite><testcase name="orders.export.manager"><error>private-example</error>'
        "</testcase></testsuite>"
    )
    corrected = cli(tmp_path, late)
    assert corrected["episodes"] == b["episodes"]
    assert corrected["checks"][1]["status"] == "check_error"
    assert corrected["revision"] == 2
    assert b"private-example" not in (tmp_path / "state/panicless.sqlite3").read_bytes()
    assert cli(tmp_path, late) == corrected
    xml.write_text('<testsuite><testcase name="orders.export.manager"/></testsuite>')
    cli(tmp_path, late, code=2)
    assert cli(tmp_path, SHOP / "B") == corrected


def test_xml_alone_cannot_confirm_access(tmp_path):
    release = tmp_path / "xml-only"
    release.mkdir()
    (release / "release.json").write_bytes((SHOP / "A/release.json").read_bytes())
    (release / "junit-onion.xml").write_text(
        '<testsuite><testcase name="orders.export.manager"/></testsuite>'
    )
    report = cli(tmp_path, release)
    assert report["observed"] == 0 and report["missing"] == 4
    assert report["checks"][-1]["junit_outcome"] == "passed"
    assert "junit_outcome" not in report["checks"][1]
    full = cli(tmp_path, SHOP / "A")
    assert full["revision"] == 2 and full["passed"] == 4


@pytest.mark.parametrize("conflict", ["event", "sequence", "deployment", "policy"])
def test_identity_conflicts_leave_history_intact(tmp_path, conflict):
    a = cli(tmp_path, SHOP / "A")
    example = copytree(SHOP, tmp_path / "input")
    path = example / "B/release.json"
    if conflict == "event":
        original = json.loads((SHOP / "A/checks.jsonl").read_bytes().splitlines()[0])
        path = example / "B/checks.jsonl"
        path.write_text(path.read_text().replace("run-184-attempt-1-case-07", original["id"]))
    elif conflict == "policy":
        path = example / "project.json"
        path.write_text(path.read_text().replace('"binding_revision": 3', '"binding_revision": 4'))
        path = example / "B/checks.jsonl"
        path.write_text(path.read_text().replace('"binding_revision":3', '"binding_revision":4'))
    elif conflict == "sequence":
        path.write_text(path.read_text().replace('"sequence": 184', '"sequence": 183'))
    else:
        for source in (path, example / "B/checks.jsonl"):
            source.write_text(source.read_text().replace("release-184", "release-183"))
    cli(tmp_path, example / "B", project=example, code=2)
    assert cli(tmp_path, SHOP / "A") == a


def test_cannot_join_different_attempts_to_prove_a_fix(tmp_path):
    b = cli(tmp_path, SHOP / "B")
    partial = copytree(SHOP / "C", tmp_path / "partial")
    rows = (partial / "checks.jsonl").read_text().splitlines()
    (partial / "checks.jsonl").write_text(rows[0] + "\n")
    c = cli(tmp_path, partial)
    assert c["episodes"] == b["episodes"]
    manager = json.loads(rows[1])
    manager["data"]["attempt"] = 2
    (partial / "checks.jsonl").write_text(json.dumps(manager))
    cli(tmp_path, partial, code=2)
    assert cli(tmp_path, SHOP / "B") == c
    assert cli(tmp_path, SHOP / "C")["episodes"][0]["closed_in"] == "release-185"


def test_reject_contradiction_of_an_archived_fix(tmp_path):
    cli(tmp_path, SHOP / "B")
    cli(tmp_path, SHOP / "C")
    next_release = tmp_path / "D"
    next_release.mkdir()
    manifest = json.loads((SHOP / "C/release.json").read_bytes())
    manifest.update(sequence=186, deployment="release-186", build="build-186")
    (next_release / "release.json").write_text(json.dumps(manifest))
    d = cli(tmp_path, next_release)

    late = copytree(SHOP / "C-late", tmp_path / "late")
    (late / "junit-web.xml").write_text(
        '<testsuite><testcase name="orders.export.viewer"><failure/></testcase></testsuite>'
    )
    cli(tmp_path, late, code=2)
    assert cli(tmp_path, next_release) == d
    assert cli(tmp_path, SHOP / "C-late") == d


def test_restore_snapshot_replays_the_same_episode_in_a_fresh_directory(tmp_path):
    from contextlib import closing

    original = tmp_path / "source"
    restored = tmp_path / "restored"
    (restored / "state").mkdir(parents=True)
    cli(original, SHOP / "A")
    opened = cli(original, SHOP / "B")
    with (
        closing(sqlite3.connect(original / "state/panicless.sqlite3")) as before,
        closing(sqlite3.connect(restored / "state/panicless.sqlite3")) as after,
    ):
        before.backup(after)
        assert after.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert after.execute("PRAGMA foreign_key_check").fetchall() == []
    assert cli(restored, SHOP / "B") == opened
    for release in ("C", "C-late"):
        assert cli(restored, SHOP / release) == cli(original, SHOP / release)
    with closing(sqlite3.connect(restored / "state/panicless.sqlite3")) as db:
        assert db.execute("SELECT id, closed_in FROM episodes").fetchall() == [
            (opened["episodes"][0]["id"], "release-185")
        ]
