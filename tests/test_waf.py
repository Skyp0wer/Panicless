"""WAF controls are independent of application authorization and coverage."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from shutil import copytree
from uuid import uuid4

import pytest

from panicless.history import check_release

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"


def check(tmp_path, directory):
    return check_release(
        project=SHOP / "project.json",
        package=ROOT / "packages/export-access/package.json",
        release=directory,
        state=tmp_path / "state",
    )


def evidence(directory):
    manifest = json.loads((directory / "release.json").read_bytes())
    return {
        **{k: manifest[k] for k in ("project", "environment", "deployment", "build")},
        "ingress": "web",
        "engine": "modsecurity-crs",
        "version": "4.32.0",
        "controls": [
            {
                "id": uuid4().hex,
                "policy": policy,
                "decision": decision,
                "status": status,
                "before": before,
                "after": after,
            }
            for policy, decision, status, before, after in (
                ("shop-v1", "allow", 200, 8, 9),
                ("shop-control-v1", "deny", 403, 9, 9),
                ("shop-v1", "allow", 200, 9, 10),
            )
        ],
    }


def save(directory, data):
    (directory / "waf.json").write_text(json.dumps(data))


def test_late_waf_revises_only_evidence(tmp_path):
    original = check(tmp_path, SHOP / "B")
    assert original["waf"] == "insufficient_data"
    directory = copytree(SHOP / "B", tmp_path / "B")
    data = evidence(directory)
    save(directory, data)
    verified = check(tmp_path, directory)
    assert verified == {
        **original,
        "revision": 2,
        "waf": "partial",
        "waf_evidence": data,
        "waf_by_ingress": {"web": data},
    }
    assert verified["violations"] == 1 and verified["missing"] == 1
    assert check(tmp_path, directory) == check(tmp_path, SHOP / "B") == verified
    assert check(tmp_path, SHOP / "C")["waf"] == "insufficient_data"


def test_conflicting_waf_does_not_import_late_application_rows(tmp_path):
    c = copytree(SHOP / "C", tmp_path / "C")
    data = evidence(c)
    save(c, data)
    original = check(tmp_path, c)
    late = copytree(SHOP / "C-late", tmp_path / "late")
    save(late, evidence(late))
    with pytest.raises(ValueError):
        check(tmp_path, late)
    assert check(tmp_path, SHOP / "C") == original
    full = check(tmp_path, SHOP / "C-late")
    assert full["revision"] == 2 and full["passed"] == 4
    assert full["waf"] == "partial" and full["waf_evidence"] == data


@pytest.mark.parametrize(
    "change",
    [
        {"project": "another"},
        {"environment": "prod"},
        {"build": "build-184"},
        {"deployment": "release-184"},
        {"ingress": "unknown"},
        {"engine": "unknown"},
        {"version": "malformed"},
        {"private": "do-not-export"},
    ],
)
def test_wrong_release_or_unknown_fields(tmp_path, change):
    c = copytree(SHOP / "C", tmp_path / "C")
    save(c, {**evidence(c), **change})
    with pytest.raises(ValueError):
        check(tmp_path, c)


@pytest.mark.parametrize(
    "change",
    [
        {"policy": "shop-v1"},
        {"decision": "allow"},
        {"status": 200},
        {"status": "403"},
        {"id": "invalid"},
        {"before": 8, "after": 8},
        {"before": "9"},
        {"after": 10},
        {"private": "do-not-export"},
    ],
)
def test_bad_control(tmp_path, change):
    c = copytree(SHOP / "C", tmp_path / "C")
    data = evidence(c)
    data["controls"][1].update(change)
    save(c, data)
    with pytest.raises(ValueError):
        check(tmp_path, c)


@pytest.mark.parametrize("error", ["repeat", "missing", "order", "no_increment"])
def test_complete_distinct_sequence_required(tmp_path, error):
    c = copytree(SHOP / "C", tmp_path / "C")
    data = evidence(c)
    controls = data["controls"]
    if error == "repeat":
        controls[2]["id"] = controls[0]["id"]
    elif error == "missing":
        controls.pop()
    elif error == "order":
        controls.reverse()
    else:
        controls[2]["after"] = controls[2]["before"]
    save(c, data)
    with pytest.raises(ValueError):
        check(tmp_path, c)


def test_waf_cannot_supply_missing_decisions_or_cover_an_inactive_profile(tmp_path):
    project = tmp_path / "project.json"
    project.write_text(
        json.dumps({**json.loads((SHOP / "project.json").read_bytes()), "profiles": ["web"]})
    )
    release = tmp_path / "C"
    release.mkdir()
    manifest = json.loads((SHOP / "C/release.json").read_bytes())
    (release / "release.json").write_text(json.dumps({**manifest, "profiles": ["web"]}))

    def submit():
        return check_release(
            project=project,
            package=ROOT / "packages/export-access/package.json",
            release=release,
            state=tmp_path / "state",
        )

    data = evidence(release)
    save(release, {**data, "ingress": "onion"})
    with pytest.raises(ValueError):
        submit()
    save(release, data)
    report = submit()
    assert report["waf"] == "verified"
    assert report["observed"] == 0 and report["missing"] == 2
    assert report["episodes"] == []


def test_each_ingress_needs_its_own_waf_controls(tmp_path):
    directory = copytree(SHOP / "C", tmp_path / "C")
    web = evidence(directory)
    save(directory, web)
    partial = check(tmp_path, directory)
    assert partial["waf"] == "partial"
    assert partial["waf_by_ingress"] == {"web": web}
    onion = {**evidence(directory), "ingress": "onion"}
    (directory / "waf-onion.json").write_text(json.dumps(onion))
    complete = check(tmp_path, directory)
    assert complete["waf"] == "verified" and complete["revision"] == 2
    assert complete["waf_by_ingress"] == {"web": web, "onion": onion}
    assert complete["checks"] == partial["checks"]
    assert check(tmp_path, SHOP / "C") == complete
    (directory / "waf-onion.json").write_text(json.dumps(web))
    with pytest.raises(ValueError):
        check(tmp_path, directory)


def test_dual_evidence_cannot_reuse_same_operations(tmp_path):
    directory = copytree(SHOP / "A", tmp_path / "A")
    web = evidence(directory)
    save(directory, web)
    (directory / "waf-onion.json").write_text(json.dumps({**web, "ingress": "onion"}))
    with pytest.raises(ValueError):
        check(tmp_path, directory)


def test_proxy_summary_uses_only_confirmed_ingresses_and_leaves_access_visible(tmp_path):
    from panicless.report import render_report

    directory = copytree(SHOP / "B", tmp_path / "B")

    def read_head():
        html = render_report(check(tmp_path, directory))
        head = html.partition('id="checks"')[0]
        assert "Нарушение прав" in head and "Недостаточно данных" in head
        return head, html

    head, _ = read_head()
    assert "WAF · нет подтверждений" in head
    save(directory, evidence(directory))
    head, _ = read_head()
    assert "WAF · Web — пройден" in head and "Onion — нет данных" in head
    onion = {**evidence(directory), "ingress": "onion"}
    (directory / "waf-onion.json").write_text(json.dumps(onion))
    head, html = read_head()
    assert "WAF · Web — пройден · Onion — пройден" in head
    assert html.count("приложение не принимало решения") == 1
    assert 'aria-labelledby="waf-web"' in html and 'aria-labelledby="waf-onion"' in html


@pytest.mark.parametrize("legacy", [False, True])
def test_relabelled_proxy_controls_do_not_certify_another_release(tmp_path, legacy):
    a = copytree(SHOP / "A", tmp_path / "A")
    b = copytree(SHOP / "B", tmp_path / "B")
    old = evidence(a)
    save(a, old)
    original = check(tmp_path, a)
    if legacy:
        # Recreate an earlier schema in this test's new disposable database.
        with closing(sqlite3.connect(tmp_path / "state/panicless.sqlite3")) as db, db:
            db.execute("DROP TABLE waf_controls")
    reused = evidence(b)
    reused["controls"][1]["id"] = old["controls"][1]["id"]
    save(b, reused)
    with pytest.raises(ValueError):
        check(tmp_path, b)
    assert check(tmp_path, a) == original
    save(b, evidence(b))
    new = check(tmp_path, b)
    assert new["revision"] == 1 and new["previous_build"] == "build-183"
    assert check(tmp_path, b) == new
