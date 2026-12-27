"""M03/M08/M09. No network, external HTML resources or raw CI data on the default path."""

import json
import socket
import sys
from html.parser import HTMLParser
from pathlib import Path
from shutil import copytree

import pytest

from panicless import __main__ as cli

SHOP = Path(__file__).resolve().parents[1] / "examples/myshop"
MARKER = "private-input-example-7724"


class StaticReport(HTMLParser):
    def handle_starttag(self, tag, attrs):
        assert tag not in {
            "script",
            "iframe",
            "embed",
            "form",
            "object",
            "link",
            "img",
            "video",
            "audio",
        }
        assert not {"src", "href", "action", "onload", "onclick"} & dict(attrs).keys()


def run(tmp_path, monkeypatch, release):
    monkeypatch.setattr(
        "sys.argv",
        [
            "panicless",
            "check",
            "--project",
            str(SHOP),
            "--release",
            str(release),
            "--state",
            str(tmp_path / "local/state"),
            "--out",
            str(tmp_path / "local/out"),
        ],
    )
    return cli.main()


def check_outputs(tmp_path, capsys):
    streams = capsys.readouterr()
    assert MARKER not in streams.out + streams.err
    for p in (tmp_path / "local").rglob("*"):
        if p.is_file():
            assert MARKER.encode() not in p.read_bytes()


def test_only_local_artifacts_no_client_ip_or_junit_diagnostics(tmp_path, monkeypatch, capsys):
    def deny_network(*args, **kwargs):
        pytest.fail("The offline CLI attempted a network operation")

    monkeypatch.setattr(socket, "getaddrinfo", deny_network)
    monkeypatch.setattr(socket.socket, "connect", deny_network)
    monkeypatch.setattr(socket.socket, "sendto", deny_network)
    source = copytree(SHOP / "B", tmp_path / "B")
    (source / "junit-web.xml").write_text(
        f'<testsuite><testcase name="orders.export.viewer"><failure message="{MARKER}"/>'
        f"<system-err>{MARKER}</system-err></testcase></testsuite>"
    )
    for release in [SHOP / "A", source, source, SHOP / "C", SHOP / "C-late"]:
        assert run(tmp_path, monkeypatch, release) == 0
        check_outputs(tmp_path, capsys)
        html = (tmp_path / "local/out/report.html").read_text()
        assert "url(" not in html.lower() and "@import" not in html
        assert "default-src 'none'" in html
        StaticReport().feed(html)


@pytest.mark.parametrize(
    "bad",
    [
        {"subject": "guest"},
        {"client_ip": MARKER},
        {"evidence_ref": f"https://example.invalid/{MARKER}?token={MARKER}"},
        {"evidence_ref": f"file:///tmp/{MARKER}"},
        {"evidence_ref": f"private/path/{MARKER}"},
    ],
)
def test_unexpected_identity_or_locator_is_rejected_without_leaking(
    tmp_path, monkeypatch, capsys, bad
):
    source = copytree(SHOP / "B", tmp_path / "B")
    path = source / "checks.jsonl"
    rows = list(map(json.loads, path.read_bytes().splitlines()))
    rows[0]["data"].update(bad)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert run(tmp_path, monkeypatch, source) == 2
    check_outputs(tmp_path, capsys)
    assert not (tmp_path / "local/state/panicless.sqlite3").exists()


@pytest.mark.parametrize("filename", ["checks.jsonl", "release.json", "junit-web.xml", "waf.json"])
def test_inputs_are_local_regular_files(tmp_path, monkeypatch, capsys, filename):
    source = copytree(SHOP / "B", tmp_path / "B")
    entry = source / filename
    outside = tmp_path / MARKER
    if entry.exists():
        entry.rename(outside)
    elif filename.endswith(".xml"):
        outside.write_text("<testsuite/>")
    # A dangling WAF link is a bad input too. Do not silently downgrade one to missing.
    entry.symlink_to(outside)
    assert run(tmp_path, monkeypatch, source) == 2
    check_outputs(tmp_path, capsys)
    assert not (tmp_path / "local/state/panicless.sqlite3").exists()


@pytest.mark.parametrize("filename", ["checks.jsonl", "release.json"])
def test_oversized_valid_json_is_refused_before_state(tmp_path, monkeypatch, capsys, filename):
    source = copytree(SHOP / "B", tmp_path / "B")
    entry = source / filename
    entry.write_bytes(b" " * 65536 + entry.read_bytes())
    assert run(tmp_path, monkeypatch, source) == 2
    check_outputs(tmp_path, capsys)
    assert not (tmp_path / "local/state/panicless.sqlite3").exists()


def test_repeated_events_also_count_toward_import_limits(tmp_path, monkeypatch, capsys):
    from panicless import inputs

    source = copytree(SHOP / "B", tmp_path / "B")
    entry = source / "checks.jsonl"
    event = entry.read_bytes().splitlines(keepends=True)[0]
    entry.write_bytes(event * 3)
    monkeypatch.setattr(inputs, "MAX_EVENTS", 2)
    assert run(tmp_path, monkeypatch, source) == 2
    monkeypatch.setattr(inputs, "MAX_EVENTS", 3)
    monkeypatch.setattr(inputs, "EVENT_LIMIT", len(event) * 3 - 1)
    assert run(tmp_path, monkeypatch, source) == 2
    check_outputs(tmp_path, capsys)
    assert not (tmp_path / "local/state/panicless.sqlite3").exists()
    monkeypatch.setattr(inputs, "EVENT_LIMIT", len(event) * 3)
    assert run(tmp_path, monkeypatch, source) == 0


def test_retired_settings_do_not_trigger_network_on_replay(tmp_path, monkeypatch, capsys):
    from panicless.workspace import database, has_table

    def stop(*args, **kwargs):
        pytest.fail("Unexpected outbound operation")

    for name in ("connect", "connect_ex", "sendto", "sendall"):
        monkeypatch.setattr(socket.socket, name, stop)
    monkeypatch.setattr(socket, "getaddrinfo", stop)
    monkeypatch.setenv("PANICLESS_TELEGRAM_BOT_TOKEN", "1:unused")
    monkeypatch.setenv("PANICLESS_TELEGRAM_CHAT_ID", "45")
    assert run(tmp_path, monkeypatch, SHOP / "A") == 0
    state = tmp_path / "local/state"
    with database(state, write=True) as db:
        assert not has_table(db, "channels")
        db.execute("CREATE TABLE channels(id INTEGER PRIMARY KEY, scope INTEGER, destination TEXT)")
        db.execute("INSERT INTO channels VALUES(1,1,'TEAM')")
    monkeypatch.setenv("PANICLESS_TELEGRAM_TEAM_BOT_TOKEN", "1:unused")
    monkeypatch.setenv("PANICLESS_TELEGRAM_TEAM_CHAT_ID", "45")
    for step in ("B", "B", "A", "C", "C-late", "C"):
        assert run(tmp_path, monkeypatch, SHOP / step) == 0
        stdout, stderr = capsys.readouterr()
        assert "unused" not in stdout and "TEAM" not in stdout and not stderr
        assert (tmp_path / "local/out/report.html").is_file()
    assert not (state / "notifications.sqlite3").exists()
    assert not (state / "delivery.json").exists()


@pytest.mark.parametrize("command", ["check", "deploy", "watch", ""])
def test_help_exposes_local_commands_only(command, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["panicless", *([command] if command else []), "--help"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    help_text = capsys.readouterr().out
    assert exc.value.code == 0 and help_text
    for removed in ("channel", "--dispatch", "--retry-dispatch", "--notify-web", "Telegram"):
        assert removed not in help_text
