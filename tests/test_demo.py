import json
import re
import socket
import sys

import pytest

from panicless import __main__ as command
from panicless import demo
from panicless.catalog import bundled
from panicless.history import check_release


def test_installed_demo_never_contacts_an_application_or_overwrites_a_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("No network"))
    monkeypatch.setattr(socket, "socket", lambda *a: pytest.fail("No network"))
    out = tmp_path / "tutorial"
    monkeypatch.setattr(sys, "argv", ["panicless", "demo", "--out", str(out)])
    assert command.main() == 0
    overview = (out / "index.html").read_text()
    links = re.findall('href="([^"]+)"', overview)
    assert links == [f"{step}/report.html" for step in ("B", "A", "B", "C", "C-late")]
    expected = [
        (4, 0, 0, "baseline"),
        (2, 1, 1, "deviation"),
        (3, 0, 1, "stable"),
        (4, 0, 0, "stable"),
    ]
    for name, (ok, bad, gap, analysis) in zip(demo.STEPS, expected, strict=True):
        report = json.loads((out / name / "report.json").read_bytes())
        assert (report["passed"], report["violations"], report["missing"]) == (ok, bad, gap)
        assert report["activity"]["web"]["analysis"]["orders.large"]["status"] == analysis
        assert report["transport"]["web"]["route"] == "unknown"
        assert not report.get("waf_by_ingress") and (out / name / "report.html").is_file()
    assert (
        check_release(
            project=out / "project.json",
            package=bundled("export-access"),
            release=out / "B",
            state=out / "state",
        )
        == report
    )
    assert command.main() == 2 and (out / "index.html").read_text() == overview


def test_incomplete_examples_do_not_leave_a_partial_install(tmp_path, monkeypatch):
    empty = tmp_path / "no-files"
    monkeypatch.setattr(demo, "samples", lambda: empty)
    with pytest.raises(OSError):
        demo.create(tmp_path / "result")
    assert not list(tmp_path.iterdir())
