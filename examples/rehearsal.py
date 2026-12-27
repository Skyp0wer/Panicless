"""Loopback-only checks of the local console and explanation adapter on MyShop B."""

import json
import os
import re
import secrets
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import TCPServer
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlencode

from panicless import advisor, console
from panicless.history import check_release
from panicless.workspace import Grant

from .myshop.live.runner import PACKAGE, ROOT


def require(value):
    if not value:
        raise ValueError("Incomplete workspace check")


@contextmanager
def running(server):
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    with server:
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join(timeout=3)
            require(not worker.is_alive())


class Loopback(HTTPServer):
    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


class Reply(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        data = json.loads(raw)
        self.server.valid = (
            self.path == "/v1/chat/completions"
            and "Authorization" not in self.headers
            and set(json.loads(data["messages"][1]["content"])) == {"access"}
            and all(name not in raw for name in (b"myshop", b"onion", b"orders.", b"ci:run"))
        )
        self.server.received += 1
        advice = {"hypothesis": "Уточнить привязку роли.", "task": "Сопоставить результаты теста."}
        message = {"role": "assistant", "content": json.dumps(advice)}
        response = json.dumps({"choices": [{"message": message, "finish_reason": "stop"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def exercise(root: Path):
    shop = ROOT / "examples/myshop"
    for build in ("A", "B"):
        report = check_release(
            project=shop / "project.json", package=PACKAGE, release=shop / build, state=root
        )
    owner = Grant(project="myshop", environment="staging", actor="rehearsal", role="owner")
    path = root / "access.json"
    path.write_text(json.dumps({"grants": [owner.model_dump()]}))
    key = secrets.token_urlsafe(32)
    previous = os.environ.get("PANICLESS_LOGIN_REHEARSAL")
    try:
        os.environ["PANICLESS_LOGIN_REHEARSAL"] = key
        app = console.Console(root, path)
    finally:
        if previous is None:
            del os.environ["PANICLESS_LOGIN_REHEARSAL"]
        else:
            os.environ["PANICLESS_LOGIN_REHEARSAL"] = previous

    server = console.Server(app, 0)
    cookie = ""

    def request(action="", fields=None):
        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=3)) as client:
            headers = {"Cookie": cookie}
            if fields is not None:
                headers.update(
                    {
                        "Origin": "http://" + server.host,
                        "Content-Type": "application/x-www-form-urlencoded",
                    }
                )
            client.request(
                "GET" if fields is None else "POST",
                "/console/" + action,
                urlencode(fields) if fields else None,
                headers,
            )
            with client.getresponse() as r:
                body = r.read().decode()
                require(key not in body and r.getheader("Cache-Control") == "no-store")
                return r.status, r.getheader("Set-Cookie", "").split(";")[0], body

    with running(server):
        code, cookie, _ = request("login", {"user": "rehearsal", "key": key})
        require(code == 303)
        code, _, page = request()
        require(code == 200 and "Нарушение и пропуск" in page)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
        note = dict(
            scope=1, episode=1, previous=0, csrf=csrf, ticket="TEST-1", choice="patch-ready"
        )
        require(request("review", note)[0] == 303)
        require("Исправлено в коде" in request()[2])
        require("Нарушение прав" in request("report/1/184")[2])
        require(request("logout", dict(scope=0, csrf=csrf))[0] == 303)
        require("Вход в панель" in request()[2])
    # Numeric bind avoids the reverse DNS call made by HTTPServer.server_bind.
    endpoint = Loopback(("127.0.0.1", 0), Reply)
    with running(endpoint):
        endpoint.received = 0
        endpoint.valid = False
        provider = advisor.Provider(
            mode="local",
            port=endpoint.server_port,
            model="test",
            sections=["access"],
            calls_per_month=1,
        )
        preview = advisor.explain(root, owner, "web", provider)
        require(preview["status"] == "preview" and endpoint.received == 0)
        for status in ("ready", "cached"):
            result = advisor.explain(root, owner, "web", provider, preview["approval"])
            require(result["status"] == status)
        private = advisor.explain(root, owner, "onion", provider, preview["approval"])
        require(private["status"] == "private" and endpoint.received == 1 and endpoint.valid)
    require(
        check_release(
            project=shop / "project.json", package=PACKAGE, release=shop / "B", state=root
        )
        == report
    )
    return {
        "http_session": "login, decision, report, logout",
        "model": "local fixture",
        "requests": endpoint.received,
        "cache_hit": True,
        "onion_requests": 0,
        "evidence_unchanged": True,
    }


def run():
    with TemporaryDirectory() as work:
        return exercise(Path(work))


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
