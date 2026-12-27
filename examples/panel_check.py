"""Use the installed command and real loopback HTTP forms on a new, disposable MyShop."""

import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode, urlsplit

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, request, require

from panicless.stack.settings import Site


def field(body, name):
    match = re.search(r'name="' + name + r'" value="([A-Za-z0-9_-]+)"', body)
    require(match, f"Missing field {name}")
    return match[1]


class Client:
    def __init__(self, url):
        parsed = urlsplit(url)
        require(
            parsed.hostname == "127.0.0.1"
            and parsed.scheme == "http"
            and parsed.path == "/console/",
            "Unexpected panel address",
        )
        self.port = parsed.port
        self.cookie = ""
        self.csrf = ""

    def http(self, page="", payload=None, status=200):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=160)
        headers = {
            "Cookie": self.cookie,
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            connection.request(
                "POST" if payload else "GET",
                "/console/" + page,
                body=urlencode(payload) if payload else None,
                headers=headers,
            )
            result = connection.getresponse()
            body = result.read().decode()
            require(result.status == status, f"Unexpected status for /{page}, {result.status}")
            require(
                result.getheader("Cache-Control") == "no-store"
                and result.getheader("X-Frame-Options") == "DENY"
                and "<script" not in body
                and "https://" not in body,
                "Unexpected external content",
            )
            if status == 303:
                require(result.getheader("Location").startswith("/console/"), "Bad return path")
                value = result.getheader("Set-Cookie", "")
                if value:
                    require(
                        "HttpOnly" in value and "SameSite=Strict" in value, "Missing cookie flags"
                    )
                    self.cookie = value.split(";")[0]
            return body
        finally:
            connection.close()

    def login(self, name, key):
        require("Вход в панель" in self.http(), "Anonymous access")
        self.http("login", {"user": name, "key": key}, 303)
        body = self.http()
        self.csrf = field(body, "csrf")
        require(key not in body, "Key leaked")
        return body

    def post(self, page, status=303, **values):
        return self.http(page, {"scope": 1, "csrf": self.csrf, **values}, status)


@contextmanager
def serve(directory):
    roles = {"ops": "owner", "reader": "viewer", "team": "developer"}
    secrets_by_role = {actor: secrets.token_urlsafe(32) for actor in roles}
    grants = [
        dict(project="myshop", environment="local", actor=actor, role=role)
        for actor, role in roles.items()
    ]
    (directory / "access.json").write_text(json.dumps({"grants": grants}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PANICLESS_", "PYTHONPATH"))}
    for actor, key in secrets_by_role.items():
        env["PANICLESS_LOGIN_" + actor.upper()] = key
    with subprocess.Popen(
        [shutil.which("panicless"), "panel", "--access", "access.json", "--json"],
        cwd=directory,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            initial = process.stdout.readline()
            require(
                all(key not in initial for key in secrets_by_role.values()), "Printed credential"
            )
            url = json.loads(initial)["url"]
            yield url, secrets_by_role
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            out, err = process.communicate(timeout=20)
            require(not (out or err) and process.returncode == 0, "Panel shutdown or output")


def evaluate(directory):
    command(directory, "init", "--example", "myshop", "--yes")
    site = Site(directory / "panicless.json")
    with serve(directory) as (url, keys):
        ops = Client(url)
        empty = ops.login("ops", keys["ops"])
        require("До первого выпуска" in empty and "установк" in empty.lower(), "Startup")
        team = Client(url)
        reader = Client(url)
        team.login("team", keys["team"])
        reader.login("reader", keys["reader"])
        command(directory, "up")
        try:
            require("Запрет проверен" in reader.http(), "Missing WAF result")
            reader.post("measure", 403)
            team.post("preview", 403, ingress="web", target="observe")
            team.post("measure")
            require("Проверка входов завершена" in team.http(), "Check did not run")
            pending = dict(ingress="web", target="learn")
            ops.post("preview", **pending)
            draft = ops.http()
            token = field(draft, "token")
            require("Предпросмотр" in draft and token not in team.http(), "Shared proposal")
            ops.post("confirm", token=token)
            require("включён режим" in ops.http(), "Learning did not start")
            ops.post("confirm", 403, token=token)
            current = command(directory, "status")["listeners"][0]
            require(current["mode"] == "learn", "Wrong policy")
            port = current["ports"]["gateway"]
            path = "/api/orders/export"
            _, manager = request(port, "/api/login", 200, {"role": "manager"})
            request(port, path, 200, cookie=manager)
            _, viewer = request(port, "/api/login", 200, {"role": "viewer"})
            for _ in range(4):
                request(port, path, 403, cookie=viewer)
            ops.post("preview", ingress="web", target="strict")
            proposal = ops.http()
            require("shop.export" in proposal and "было бы пауз 2" in proposal, "Missing estimate")
            ops.post("confirm", token=field(proposal, "token"))
            require("Строгий" in ops.http(), "Strict missing")
            status = command(directory, "status")["listeners"][0]
            require(status["mode"] == "strict", "Strict not activated")
            port = status["ports"]["gateway"]
            for code in (403, 403, 429):
                request(port, path, code, cookie=viewer)
            request(port, path, 200, cookie=manager)
            request(port, "/api/orders", 201, {"product_id": 1, "quantity": 1}, viewer)
            team.post("measure")
            require("Экспорт CSV 1" in team.http(), "No pause detail")
            require("Panicless" in reader.http("flow/web"), "Missing observed traffic")
            reader.http("flow/onion", status=403)
            command(
                directory, "deploy", "--sequence", "1", "--deployment", "release-1", "--build", "C1"
            )
            command(directory, "watch", "--once")
            view = reader.http()
            require(
                "Локальная проверка пройдена" in view and "release-1" in view,
                "First release not available",
            )
            require("Локальный шаблон" in team.http("advice/web"), "Local advice missing")
            require("Решения приложения" in reader.http("report/1/1"), "No evidence")
            for actor in (reader, team, ops):
                actor.post("channel", 400, previous="0", destination="LOCAL_TEST")
                page = actor.http()
                require(
                    all(
                        word not in page
                        for word in ("/console/channel", 'name="destination"', "LOCAL_TEST")
                    ),
                    "Retired form or recipient present",
                )
            require(
                not (site.data / "history/notifications.sqlite3").exists()
                and not (site.data / "delivery.json").exists(),
                "Unexpected delivery state",
            )
            ops.post("logout", scope=0)
            require("Вход в панель" in ops.http(), "Session did not end")
            return dict(
                ok=True,
                roles=3,
                pre_deploy=True,
                strict=True,
                shadow_pauses=2,
                observed_pauses=1,
                manager=True,
                checkout=True,
                offline_advice=True,
                replay_rejected=True,
                retired_form_rejected=True,
                egress_requested=False,
            )
        finally:
            command(directory, "down", "--purge")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="panicless-panel-") as work:
        print(json.dumps(evaluate(Path(work))))
