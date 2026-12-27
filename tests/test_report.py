"""Offline developer reports built from the same snapshots as the CLI."""

from html import escape
from pathlib import Path

import pytest

from panicless.history import check_release
from panicless.report import render_report

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def check(tmp_path):
    def run(release, project="myshop"):
        directory = ROOT / "examples" / project
        return check_release(
            project=directory / "project.json",
            package=ROOT / "packages/export-access/package.json",
            release=directory / release,
            state=tmp_path,
        )

    return run


def test_history_highlights_incident_missing_data_and_recovery(check):
    first = render_report(check("A"))
    assert "Первый выпуск" in first and "4 из 4" in first
    b = check("B")
    html = render_report(b)
    assert "3 из 4" in html and "build-183" in html and "build-184" in html
    assert "Нарушение" in html and "Недостаточно данных" in html and "Что сделать" in html
    assert "Просмотрщик" in html and "Менеджер" in html
    assert "Web" in html and "Onion" in html
    assert "orders.export.manager" in html and b["checks"][0]["evidence_ref"] in html
    assert "Открыт" in html and "release-184" in html
    assert "Нет данных о работе WAF" in html
    assert render_report(check("B")) == html
    c = render_report(check("C"))
    assert "Закрыт" in c and "release-185" in c and "Недостаточно данных" in c
    late = render_report(check("C-late"))
    assert "4 из 4" in late and "Недостаточно данных" not in late and "Ревизия 2" in late


def test_booking_roles_and_simulated_ingress(check):
    report = check("A", "booking")
    report["environment"] = "docker-lab"
    html = render_report(report)
    assert "Оператор" in html and "Менеджер" not in html
    assert "имитация" in html and "Tor" in html


def test_rollback_does_not_claim_historical_fix(check):
    report = check("B")
    after = check("C-late")
    after.update(rollback_to="release-183", episodes=report["episodes"])
    html = render_report(after)
    assert "Откат" in html and "release-183" in html and "Открыт" in html


def test_waf_evidence_is_separate_from_access_decisions(check):
    report = check("A")
    report["waf_evidence"] = {
        "engine": "modsecurity-crs",
        "version": "4.32.0",
        "ingress": "web",
        "controls": [
            {
                "policy": "shop-v1",
                "decision": "deny",
                "status": 403,
                "id": "proxy-event-id",
                "before": 1,
                "after": 1,
            }
        ],
    }
    assert "proxy-event-id" not in render_report(report)
    report["waf"] = "verified"
    html = render_report(report)
    for field in ("modsecurity-crs", "4.32.0", "shop-v1", "403", "proxy-event-id", "deny"):
        assert field in html
    assert "приложение не принимало решения" in html


def test_report_is_self_contained_and_escapes_all_untrusted_text(check):
    report = check("B")
    value = '</style><script src="//example.invalid"></script><img src=x>&'
    report["project"] = value
    report["checks"][0]["evidence_ref"] = value
    report["episodes"][0]["opened_in"] = value
    report["waf"] = "verified"
    report["waf_evidence"] = {
        "engine": value,
        "version": "1",
        "ingress": "web",
        "controls": [
            {
                "policy": value,
                "decision": "allow",
                "status": 200,
                "id": value,
                "before": 0,
                "after": 1,
            }
        ],
    }
    html = render_report(report)
    assert html.count(escape(value)) >= 6
    assert 'lang="ru"' in html and "viewport" in html and "default-src 'none'" in html
    assert not any(tag in html for tag in ("<script", "<img", "<link", "href=", "url("))
