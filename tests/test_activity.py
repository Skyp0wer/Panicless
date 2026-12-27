"""Owner-provided counters and business assertions follow the normal release history."""

import json
import shutil
from pathlib import Path
from uuid import uuid4

import pytest

from panicless.history import check_release
from panicless.report import render_report

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
PACKAGE = ROOT / "packages/export-access/package.json"


def sample(hits=2, total=30, *, baseline="release-183", policy="a" * 64):
    return {
        "baseline": baseline,
        "policy_sha256": policy,
        "cohort": "viewer.checkout.v1",
        "metrics": {"orders.large": {"hits": hits, "total": total}},
        "checks": {
            "orders.one": {
                "id": uuid4().hex,
                "expected": 201,
                "status": 201,
                "body_ok": True,
                "reached": True,
            }
        },
    }


@pytest.fixture
def import_shop(tmp_path):
    def run(build, *, web=None, onion=None, change=None):
        folder = tmp_path / build
        if not folder.exists():
            shutil.copytree(SHOP / build, folder)
        if web or onion:
            manifest = json.loads((folder / "release.json").read_bytes())
            activity = {k: manifest[k] for k in ("project", "environment", "deployment", "build")}
            activity["profiles"] = {k: v for k, v in (("web", web), ("onion", onion)) if v}
            if change:
                change(activity)
            (folder / "activity.json").write_text(json.dumps(activity))
        return check_release(
            project=SHOP / "project.json",
            package=PACKAGE,
            release=folder,
            state=tmp_path / "history",
        )

    return run


def test_pinned_baseline_does_not_learn_the_spike_or_mix_access_control(import_shop):
    a = import_shop("A", web=sample())
    b = import_shop("B", web=sample(12))
    c = import_shop("C", web=sample())
    assert a["activity"]["web"]["analysis"]["orders.large"]["status"] == "baseline"
    alert = b["activity"]["web"]["analysis"]["orders.large"]
    assert alert["status"] == "deviation" and alert["delta_pp"] == 33.3
    assert alert["reference"] == {"hits": 2, "total": 30}
    assert b["violations"] == 1 and b["activity"]["web"]["failed"] == []
    recovery = c["activity"]["web"]["analysis"]["orders.large"]
    assert recovery["status"] == "stable" and recovery["delta_pp"] == 0
    assert c["episodes"][0]["closed_in"] == "release-185"
    assert import_shop("C") == c
    assert import_shop("B") == c


@pytest.mark.parametrize(
    ("h1", "t1", "h2", "t2", "state"),
    [
        (1, 20, 5, 20, "deviation"),
        (6, 20, 1, 20, "deviation"),
        (2, 20, 8, 30, "stable"),
        (0, 20, 0, 20, "stable"),
        (0, 0, 20, 20, "insufficient_data"),
        (0, 20, 12, 19, "insufficient_data"),
        (0, 19, 20, 20, "insufficient_data"),
        (1, 20, 5, 100, "stable"),
    ],
)
def test_rate_counts_and_exact_threshold(import_shop, h1, t1, h2, t2, state):
    import_shop("A", web=sample(h1, t1))
    row = import_shop("B", web=sample(h2, t2))["activity"]["web"]["analysis"]["orders.large"]
    assert row["status"] == state
    if state == "insufficient_data":
        assert row["delta_pp"] is None


def test_separate_ingress_masks_missing_or_incompatible_baselines(import_shop):
    import_shop("A", web=sample(0), onion=sample(18))
    b = import_shop("B", web=sample(18), onion=sample(18))
    assert b["activity"]["web"]["analysis"]["orders.large"]["status"] == "deviation"
    assert b["activity"]["onion"]["analysis"]["orders.large"]["status"] == "stable"
    one, two = sample(9, policy="b" * 64), sample(10)
    two["cohort"] = "manager.checkout.v1"
    c = import_shop("C", web=one, onion=two)
    for profile in c["activity"].values():
        assert profile["analysis"]["orders.large"]["status"] == "insufficient_data"


def test_late_activity_revision_preserves_rights_and_rejects_rewrites(import_shop):
    original = import_shop("A")
    assert "activity" not in original
    current = sample()
    current["checks"]["orders.one"]["body_ok"] = False
    a = import_shop("A", web=current)
    assert a["revision"] == 2 and a["episodes"] == original["episodes"]
    assert a["violations"] == 0 and a["activity"]["web"]["failed"] == ["orders.one"]
    with pytest.raises(ValueError):
        import_shop("A", web=sample())
    assert import_shop("A", web=current) == a
    b = import_shop("B", web=sample(27))
    assert b["activity"]["web"]["analysis"]["orders.large"]["status"] == "insufficient_data"
    assert "orders.one" in render_report(a) or "одной" in render_report(a).lower()


@pytest.mark.parametrize(
    "damage",
    [
        "profile",
        "unknown",
        "counter",
        "boolean",
        "extra",
        "negative",
        "secret",
        "build",
        "large",
    ],
)
def test_bad_input_never_commits_a_revision(import_shop, damage):
    clean = import_shop("A")

    def change(data):
        profile = data["profiles"]["web"]
        rate = profile["metrics"]["orders.large"]
        if damage == "profile":
            data["profiles"]["outside"] = profile
        if damage == "unknown":
            profile["unexpected"] = "private"
        if damage == "counter":
            rate["hits"] = 31
        if damage == "boolean":
            rate["total"] = True
        if damage == "extra":
            rate["cookie"] = "private"
        if damage == "negative":
            rate["hits"] = -1
        if damage == "secret":
            profile["metrics"]["/some?query=private"] = rate
        if damage == "build":
            data["build"] = "build-185"
        if damage == "large":
            rate["total"] = 2**65

    with pytest.raises(ValueError):
        import_shop("A", web=sample(), change=change)
    assert clean["revision"] == 1
    assert import_shop("A", web=sample())["revision"] == 2


def test_baseline_must_be_present_not_future_or_another_comparison(import_shop):
    a = import_shop("A", web=sample(baseline="release-185"))
    assert a["activity"]["web"]["analysis"]["orders.large"]["reason"] == "missing_baseline"
    b = import_shop("B", web=sample(29))
    assert b["activity"]["web"]["analysis"]["orders.large"]["status"] == "insufficient_data"
    c = import_shop("C", web=sample(9, baseline="release-184"))
    assert c["activity"]["web"]["analysis"]["orders.large"]["status"] == "insufficient_data"


def test_repeated_operation_invalidates_entire_transaction(import_shop):
    first = sample()
    import_shop("A", web=first)
    with pytest.raises(ValueError):
        import_shop("B", web=first)
    with pytest.raises(ValueError):
        import_shop("B", web=first, onion=first)
    b = import_shop("B", web=sample())
    assert b["revision"] == 1 and len(b["episodes"]) == 1
    assert b["activity"]["web"]["baseline_revision"] == 1


def test_late_second_profile_retains_first_and_does_not_duplicate_business_checks(import_shop):
    first, second = sample(), sample()
    a = import_shop("A", web=first)
    assert "Onion · Показатели и бизнес-проверки не поступили" in render_report(a)
    merged = import_shop("A", onion=second)
    assert merged["activity"]["web"] == a["activity"]["web"]
    assert merged["revision"] == 2
    assert import_shop("A", web=first, onion=second) == merged
    assert import_shop("A", onion=second) == merged
    assert "не поступили" not in render_report(merged)


@pytest.mark.parametrize("kind", ["oversize", "symlink", "duplicate"])
def test_profile_input_is_bounded_unambiguous_and_regular(tmp_path, import_shop, kind):
    import_shop("A")
    p = tmp_path / "A/activity.json"
    if kind == "oversize":
        p.write_text(" " * 65537)
    elif kind == "symlink":
        p.symlink_to(tmp_path / "absent")
    elif kind == "duplicate":
        import_shop("A", web=sample())
        p.write_text(p.read_text().replace('"hits": 2', '"hits": 3, "hits": 2'))
    with pytest.raises(ValueError):
        import_shop("A")


def test_failed_business_rule_cannot_hide_behind_correct_status(import_shop):
    bad = sample()
    bad["checks"]["orders.one"]["reached"] = False
    a = import_shop("A", web=bad)
    assert a["activity"]["web"]["failed"] == ["orders.one"]
    html = render_report(a)
    assert "До магазина не дошло" in html and "<details open>" in html
    assert "<h1>Есть расхождения в бизнес-проверках" in html
    assert "Права на экспорт подтверждены" not in html


def test_real_cli_replay_and_report_have_no_profile_data_leak(tmp_path, import_shop):
    import subprocess
    import sys

    import_shop("A", web=sample())
    original = import_shop("B", web=sample(12))
    out = tmp_path / "reports"
    for k in ("A", "B", "B"):
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "panicless",
                "check",
                "--project",
                SHOP,
                "--package",
                PACKAGE,
                "--release",
                tmp_path / k,
                "--out",
                out,
                "--state",
                tmp_path / "other-state",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=20,
        )
    assert json.loads((out / "report.json").read_bytes()) == original
    html = (out / "report.html").read_text()
    assert "+33,3" in html and "12 из 30" in html and "Было 2 из 30" in html
    assert "default-src 'none'" in html and "<script" not in html and "href=" not in html
    assert original["activity"]["web"]["window"]["checks"]["orders.one"]["id"] not in html


def test_late_statistical_signal_without_role_incident_on_another_build(import_shop):
    # The detector must follow observations, not the lab labels.
    import_shop("A", web=sample(2))
    b = import_shop("B", web=sample(2))
    c = import_shop("C", web=sample(18))
    assert (
        b["violations"] == 1
        and b["activity"]["web"]["analysis"]["orders.large"]["status"] == "stable"
    )
    assert (
        c["violations"] == 0
        and c["activity"]["web"]["analysis"]["orders.large"]["status"] == "deviation"
    )
    assert c["episodes"][0]["closed_in"] == "release-185"


@pytest.mark.parametrize("filename", ["release.json", "checks.jsonl", "project.json", "waf.json"])
def test_other_evidence_inputs_reject_ambiguous_keys(tmp_path, filename):
    local = tmp_path / "shop"
    shutil.copytree(SHOP / "A", local)
    shutil.copyfile(SHOP / "project.json", local / "project.json")
    path = local / filename
    if filename == "waf.json":
        path.write_text('{"engine":"modsecurity-crs","engine":"modsecurity-crs"}')
    else:
        body = path.read_text()
        assert '"project"' in body
        path.write_text(body.replace('"project"', '"project":"myshop","project"', 1))
    with pytest.raises(ValueError, match="Повтор поля"):
        check_release(
            project=local / "project.json", package=PACKAGE, release=local, state=tmp_path / "state"
        )
    assert not (tmp_path / "state" / "panicless.sqlite3").exists()
