"""Small, authenticated, loopback-only operator console. No scripts or outbound actions."""

import json
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import nullcontext
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from threading import BoundedSemaphore, Lock
from urllib.parse import parse_qsl

from pydantic import Field

from . import dashboard, decisions, updates
from .inputs import present, read_input, unique_json
from .models import Record
from .page import page
from .report import render_report
from .workspace import Grant, Scope, database, filename, lookup

PREFIX = "/console/"
SESSION_LIFETIME = 1800
COOKIE = "panicless_console"


class Access(Record):
    grants: list[Grant] = Field(min_length=1, max_length=128)


@dataclass
class Session:
    user: str
    csrf: str
    expiry: float


def login():
    return page(
        "Вход · Panicless",
        "Контроль выпусков",
        """<h1>Вход в панель</h1>
<p>Используйте имя и ключ, которые выдал владелец этой установки.</p>
<form class="operation" action="/console/login" method="post">
<label>Имя<input name="user" autocomplete="username" required maxlength="32"></label>
<label>Ключ доступа<input name="key" type="password" maxlength="128"
 autocomplete="current-password" required></label>
<button>Войти</button></form>
<p class="meta">Сеанс действует 30 минут. Страница работает без JavaScript.</p>""",
        forms=True,
        styles=dashboard.STYLES,
    )


class Console:
    def __init__(
        self,
        state: Path,
        access: Path | Access,
        *,
        single: Scope | None = None,
        local_key: str | None = None,
    ):
        self.state = state
        self.grants = defaultdict(dict)
        self.sessions: dict[str, Session] = {}
        self.credentials = {}
        self.lock = Lock()
        self.failures = deque()
        policy = (
            access
            if isinstance(access, Access)
            else Access.model_validate(unique_json(read_input(access)))
        )
        fresh = single is not None and not present(filename(state))
        with nullcontext() if fresh else database(state) as db:
            for grant in policy.grants:
                user = grant.actor
                if single and (grant.project, grant.environment) != (
                    single.project,
                    single.environment,
                ):
                    raise ValueError("Access outside installation")
                key = local_key or os.environ.get(f"PANICLESS_LOGIN_{user.upper()}", "")
                sid = 1 if fresh else lookup(db, grant)
                if (
                    "actor" not in grant.model_fields_set
                    or sid in self.grants[user]
                    or not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", key)
                    or (user not in self.credentials and key in self.credentials.values())
                ):
                    raise ValueError("Check grants and console credentials")
                self.grants[user][sid] = grant
                self.credentials[user] = key

    def authenticate(self, user: str, key: str) -> str:
        with self.lock:
            now = time.monotonic()
            while self.failures and self.failures[0] <= now - 60:
                self.failures.popleft()
            if len(self.failures) >= 12:
                raise PermissionError("Try later")
            reference = self.credentials.get(user, "")
            if not (key.isascii() and secrets.compare_digest(key, reference) and reference):
                self.failures.append(now)
                raise PermissionError("Login failed")
            self.sessions = {k: v for k, v in self.sessions.items() if v.expiry > now}
            if len(self.sessions) >= 128:
                raise PermissionError("Too many sessions")
            token = secrets.token_urlsafe(32)
            self.sessions[token] = Session(user, secrets.token_urlsafe(32), now + SESSION_LIFETIME)
            return token

    def authorize(self, cookie: str) -> tuple[str, Session]:
        jar = SimpleCookie()
        jar.load(cookie)
        token = jar[COOKIE].value if COOKIE in jar else ""
        with self.lock:
            session = self.sessions.get(token)
            if not session or session.expiry <= time.monotonic():
                self.sessions.pop(token, None)
                raise PermissionError("Session expired")
            return token, session

    def view(self, session: Session, path: str):
        grants = self.grants[session.user]
        if path == PREFIX:
            return dashboard.render(
                dashboard.snapshot(self.state, list(grants.values())), csrf=session.csrf
            )
        match = re.fullmatch(r"/console/report/([0-9]{1,18})/([0-9]{1,19})", path)
        if not match:
            raise ValueError("Unknown page")
        sid, sequence = map(int, match.groups())
        with database(self.state) as db:
            if sid not in grants or lookup(db, grants[sid]) != sid or sequence >= 2**63:
                raise PermissionError("No access")
            row = db.execute(
                """SELECT p.body FROM reports p JOIN releases r ON r.id=p.release_id
                   WHERE r.scope=? AND r.sequence=? ORDER BY p.revision DESC LIMIT 1""",
                (sid, sequence),
            ).fetchone()
            if not row:
                raise ValueError("Unknown release")
        return render_report(json.loads(row["body"]))

    def apply(self, cookie: str, path: str, fields: dict[str, str]) -> int | str:
        token, session = self.authorize(cookie)
        csrf = fields.pop("csrf", "")
        if not csrf.isascii() or not secrets.compare_digest(session.csrf, csrf):
            raise PermissionError("Request rejected")
        sid = int(fields.pop("scope", ""))
        if path == "/console/logout" and not fields and not sid:
            with self.lock:
                self.sessions.pop(token, None)
            return 0
        grant = self.grants[session.user].get(sid)
        if not grant:
            raise PermissionError("No access")
        return self.action(session, grant, sid, path, fields)

    def action(self, session, grant, sid, path, fields):
        with database(self.state, write=True) as db:
            if lookup(db, grant) != sid:
                raise PermissionError("Scope changed")
            if path == "/console/review" and fields.keys() == {
                "episode",
                "previous",
                "choice",
                "ticket",
            }:
                choice = dashboard.CHOICES.get(fields["choice"])
                if not choice:
                    raise ValueError("Unknown decision")
                value, reason, days, _ = choice
                note = decisions.Annotation(
                    episode=int(fields["episode"]),
                    previous=int(fields["previous"]),
                    decision=value,
                    reason=reason,
                    ticket=fields["ticket"] or None,
                    review_days=days,
                )
                decisions.annotate(db, grant, note)
            elif path == "/console/policy" and fields.keys() == {"choice", "approval"}:
                if fields["choice"] not in ("approve", "reject"):
                    raise ValueError("Invalid choice")
                updates.decide(db, grant, fields["approval"], accept=fields["choice"] == "approve")
            elif path == "/console/rollback" and not fields:
                updates.revert(db, grant)
            else:
                raise ValueError("Unknown action")
        return sid


class Handler(BaseHTTPRequestHandler):
    server_version = "Panicless"
    sys_version = ""
    timeout = 5

    def log_message(self, *args):
        # Never log submitted values, credentials, headers, paths or query strings.
        pass

    def send_error(self, code, message=None, explain=None):
        text = {
            400: "Проверьте поля и откройте актуальную страницу.",
            403: "Проверьте имя и ключ, срок сеанса или права на действие.",
            503: "Установка занята или недоступна. Повторите через несколько секунд.",
        }.get(code, "Запрос отклонён.")
        self.reply(
            code,
            page(
                "Ошибка",
                "Панель",
                f"<h1>Действие не выполнено</h1><p>{text}</p>"
                '<p><a href="/console/">Вернуться в панель</a></p>',
            ),
        )

    def reply(self, status, body="", *, cookie=None, location=None):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
            "form-action 'self'; base-uri 'none'",
        )
        if location:
            self.send_header("Location", location)
        if cookie is not None:
            duration = SESSION_LIFETIME if cookie else 0
            self.send_header(
                "Set-Cookie",
                f"{COOKIE}={cookie}; HttpOnly; SameSite=Strict; Path={PREFIX}; Max-Age={duration}",
            )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def form(self):
        if (
            self.headers.get_all("Origin") != ["http://" + self.server.host]
            or self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]
            or self.headers.get("Transfer-Encoding") is not None
            or len(self.headers.get_all("Content-Length", [])) != 1
        ):
            raise PermissionError("Invalid form")
        size = int(self.headers["Content-Length"])
        if not 0 < size <= 4096:
            raise ValueError("Invalid length")
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise ValueError("Truncated input")
        pairs = parse_qsl(
            raw.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=8,
            errors="strict",
        )
        if len(pairs) != len(dict(pairs)):
            raise ValueError("Duplicate field")
        return dict(pairs)

    def dispatch(self):
        app = self.server.app
        if self.headers.get_all("Host") != [self.server.host]:
            raise PermissionError("Invalid Host")
        cookie = self.headers.get("Cookie", "")
        if self.command == "GET":
            if self.path == "/":
                return self.reply(303, location=PREFIX)
            try:
                _, session = app.authorize(cookie)
            except PermissionError:
                if self.path == PREFIX:
                    return self.reply(200, login(), cookie="")
                raise
            return self.reply(200, app.view(session, self.path))
        fields = self.form()
        if self.path == "/console/login" and fields.keys() == {"user", "key"}:
            token = app.authenticate(fields["user"], fields["key"])
            return self.reply(303, location=PREFIX, cookie=token)
        sid = app.apply(cookie, self.path, fields)
        if not sid:
            return self.reply(303, location=PREFIX, cookie="")
        anchor = sid if sid in ("operation", "overview") else f"scope-{sid}"
        return self.reply(303, location=PREFIX + "#" + anchor)

    def do_GET(self):
        try:
            self.dispatch()
        except (PermissionError, CookieError):
            self.send_error(403)
        except (ValueError, KeyError):
            self.send_error(400)
        except (OSError, sqlite3.Error):
            self.send_error(503)

    do_POST = do_GET


class Server(ThreadingHTTPServer):
    def __init__(self, app: Console, port: int):
        self.app = app
        self.slots = BoundedSemaphore(16)
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"

    def server_bind(self):
        # Numeric loopback only. No reverse-lookup at startup.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Suppress the default traceback and network address on client disconnects.
        pass


def serve(state, access, port):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid local port")
    with Server(Console(state, access), port) as server:
        print(f"http://{server.host}{PREFIX}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return
