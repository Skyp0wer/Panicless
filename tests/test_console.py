"""Per-environment grants, time-limited sessions, redaction and scriptless operation."""

import io
import json
import re
import secrets
from http.cookies import SimpleCookie
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from panicless import __main__ as command
from panicless import console, dashboard
from panicless.history import check_release
from panicless.workspace import database

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/export-access/package.json"


def setup(tmp_path, monkeypatch):
    roles = {"read": "viewer", "dev": "developer", "ops": "owner"}
    keys = {k: secrets.token_urlsafe(32) for k in roles}
    for actor, key in keys.items():
        monkeypatch.setenv("PANICLESS_LOGIN_" + actor.upper(), key)
    grants = [
        dict(project="myshop", environment="staging", actor=user, role=role)
        for user, role in roles.items()
    ]
    for project in ("myshop", "booking"):
        folder = ROOT / "examples" / project
        for build in ("A", "B"):
            check_release(
                project=folder / "project.json",
                package=PACKAGE,
                release=folder / build,
                state=tmp_path,
            )
    config = tmp_path / "access.json"
    config.write_text(json.dumps({"grants": grants}))
    return console.Console(tmp_path, config), keys


def client(
    app,
    method="GET",
    path="/console/",
    cookie="",
    origin="http://127.0.0.1:18768",
    fields=None,
    host="127.0.0.1:18768",
):
    """Drive the same HTTP handler on in-memory streams without binding any port."""
    data = urlencode(fields or {}).encode()
    message = (
        f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nOrigin: {origin}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(data)}\r\n\r\n"
    ).encode() + data
    response = bytearray()

    class Memory:
        def makefile(self, *args):
            return io.BytesIO(message)

        def settimeout(self, *args):
            pass

        def sendall(self, value):
            response.extend(value)

    server = SimpleNamespace(app=app, host="127.0.0.1:18768")
    console.Handler(Memory(), ("127.0.0.1", 1), server)
    lines, body = response.decode().split("\r\n\r\n", 1)
    return int(lines.split()[1]), lines, body


def login(app, user, key):
    code, lines, _ = client(app, "POST", "/console/login", fields={"user": user, "key": key})
    assert code == 303 and "HttpOnly" in lines and "SameSite=Strict" in lines and key not in lines
    jar = SimpleCookie()
    jar.load(lines.split("Set-Cookie: ")[1].split("\r\n")[0])
    cookie = jar.output(header="").strip().split(";")[0]
    code, headers, body = client(app, cookie=cookie)
    assert code == 200 and "Cache-Control: no-store" in headers
    assert "booking" not in body and "myshop" in body and "Нарушение и пропуск" in body
    assert "form-action 'self'" in headers and "<script" not in body
    csrf = re.search(r'name="csrf" value="([^"]+)"', body)[1]
    return cookie, csrf, body


@pytest.mark.parametrize("role", ["read", "dev", "ops"])
def test_scoped_login_action_and_logout(tmp_path, monkeypatch, role, capsys):
    app, keys = setup(tmp_path, monkeypatch)
    assert "Вход в панель" in client(app)[2]
    cookie, csrf, page = login(app, role, keys[role])
    assert "Управление" not in page and "destination" not in page
    assert ("Взять в работу" in page) == (role != "read")
    assert client(app, path="/console/report/1/184", cookie=cookie)[0] == 200
    assert client(app, path="/console/report/2/184", cookie=cookie)[0] == 403
    fields = dict(scope=1, episode=1, previous=0, csrf=csrf, ticket="DEV-1", choice="patch-ready")

    def change(**overrides):
        return client(app, "POST", "/console/review", cookie, fields=fields | overrides)[0]

    assert change(csrf="unknown") == 403
    assert change(scope=2) == 403
    assert change(episode=2) in (400, 403)
    assert change() == (403 if role == "read" else 303)
    if role != "read":
        assert "Исправлено в коде" in client(app, cookie=cookie)[2]
    assert change(choice="mapping", previous=1) == (303 if role == "ops" else 403)
    channel = dict(scope=1, previous=0, csrf=csrf, destination="TEAM")
    status = client(app, "POST", "/console/channel", cookie, fields=channel)[0]
    assert status == 400
    assert client(app, "POST", "/console/logout", cookie, fields=dict(scope=0, csrf=csrf))[0] == 303
    assert change() == 403
    assert "Вход в панель" in client(app, cookie=cookie)[2]
    assert capsys.readouterr() == ("", "")


def test_wrong_origin_repeated_fields_unknown_template_and_expiry(tmp_path, monkeypatch):
    app, keys = setup(tmp_path, monkeypatch)
    credentials = {"user": "ops", "key": keys["ops"]}
    for name in ("origin", "host"):
        code = client(
            app, "POST", "/console/login", fields=credentials, **{name: "other.example.invalid"}
        )[0]
        assert code == 403
    assert client(app, "POST", "/console/login", fields=[("user", "ops")] * 2)[0] == 400
    assert client(app, "POST", "/console/login", fields={"user": "ops", "key": "unknown"})[0] == 403
    cookie, _, _ = login(app, "ops", keys["ops"])
    assert client(app, path="/console/other", cookie=cookie)[0] == 400
    app.authorize(cookie)[1].expiry = 0
    assert "Вход в панель" in client(app, cookie=cookie)[2]
    monkeypatch.delenv("PANICLESS_LOGIN_OPS")
    with pytest.raises(ValueError):
        console.Console(tmp_path, tmp_path / "access.json")


def test_export_requires_scope_or_intentional_all_and_escapes_all_values(tmp_path, monkeypatch):
    app, keys = setup(tmp_path, monkeypatch)
    folder = tmp_path / "out"
    argv = ["panicless", "dashboard", "--state", str(tmp_path), "--out", str(folder)]
    monkeypatch.setattr("sys.argv", argv)
    assert command.main() == 2 and not folder.exists()
    monkeypatch.setattr("sys.argv", argv + ["--project", "myshop", "--environment", "staging"])
    assert command.main() == 0
    assert "booking" not in (folder / "index.json").read_text()
    monkeypatch.setattr("sys.argv", argv + ["--all"])
    assert command.main() == 0
    raw = json.loads((folder / "index.json").read_text())
    assert len(raw["projects"]) == 2
    preview = dashboard.render(raw, demo=True)
    assert "В одном выпуске могут быть" in preview
    assert "Учебная сборка B" in preview
    assert "Пропуски" in preview and "Число окружений" in preview
    raw["projects"][0]["report"]["project"] = "<script>alert(1)</script>"
    html = dashboard.render(raw)
    assert "&lt;script&gt;" in html and "<script" not in html
    assert "<form" not in html and "form-action 'none'" in html
    assert all(key not in html for key in keys.values())
    assert len(re.findall(r'id="checks-[0-9]+"', html)) == 2
    with database(app.state) as db:
        assert db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] == 0
