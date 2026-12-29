"""User-initiated GitHub contact only. No installation, web client or diagnostics."""

import socket
import subprocess
import sys
import tomllib
import webbrowser
from pathlib import Path

from panicless.__main__ import main, version


def test_feedback_is_static_and_does_not_consult_the_installation(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kw):
        raise AssertionError("The feedback command must work offline")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(webbrowser, "open", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setenv("PANICLESS_PROJECT", "private-fixture")
    config = tmp_path / "panicless.json"
    config.write_text("invalid private-fixture")
    monkeypatch.setattr(sys, "argv", ["panicless", "feedback"])
    assert main() == 0
    message = capsys.readouterr().out
    assert (
        version() in message and "private-fixture" not in message and str(tmp_path) not in message
    )
    assert list(tmp_path.iterdir()) == [config]
    root = Path(__file__).resolve().parents[1]
    urls = tomllib.loads((root / "pyproject.toml").read_text())["project"]["urls"]
    links = [line for line in message.splitlines() if line.startswith("https:")]
    assert links == [urls["Feedback"], urls["Repository"] + "/security/advisories/new"]
    assert all(link in (root / "README.md").read_text() for link in links)
