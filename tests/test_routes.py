"""M07. Transport evidence and application decisions have independent scopes."""

import json
from pathlib import Path
from shutil import copytree

import pytest

from panicless.history import check_release
from panicless.report import render_report

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"


def sample(tmp_path, routes, required=False):
    release = tmp_path / "A"
    if not release.exists():
        copytree(SHOP / "A", release)
    manifest = json.loads((SHOP / "A/release.json").read_bytes())
    (release / "release.json").write_text(json.dumps({**manifest, "transport": routes}))
    project = json.loads((SHOP / "project.json").read_bytes())
    config = tmp_path / "project.json"
    config.write_text(json.dumps({**project, "public_tls_required": required}))
    return check_release(
        project=config,
        package=ROOT / "packages/export-access/package.json",
        release=release,
        state=tmp_path / "state",
    )


def test_transport_does_not_infer_tls_or_access(tmp_path):
    report = sample(tmp_path, {"web": "local-http", "onion": "isolated-tor"})
    assert report["passed"] == 4 and report["waf"] == "insufficient_data"
    assert report["transport"]["onion"]["route"] == "isolated-tor"
    assert report["transport"]["web"]["public_tls"] == "not_applicable"
    assert "изолированн" in render_report(report).lower()
    assert "Неприменимо" in render_report(report)
    with pytest.raises(ValueError):
        sample(tmp_path, {"web": "local-http", "onion": "simulation"})


def test_missing_tls_signal_is_reported_when_required(tmp_path):
    report = sample(tmp_path, {"web": "local-http", "onion": "simulation"}, required=True)
    assert report["transport"]["web"]["public_tls"] == "insufficient_data"
    assert report["transport"]["onion"]["status"] == "simulated"
    assert "нет подтверждения TLS" in render_report(report)


@pytest.mark.parametrize(
    "route",
    [
        {"web": "isolated-tor"},
        {"bogus": "simulation"},
        {"onion": "local-http"},
        {"onion": "external"},
    ],
)
def test_bad_transport_cannot_claim_coverage(tmp_path, route):
    with pytest.raises(ValueError):
        sample(tmp_path, route)
