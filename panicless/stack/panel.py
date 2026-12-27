"""Single-installation operator panel, including the period before the first deployment."""

import json
import os
import re
import secrets
import sqlite3
import sys
import time
from contextlib import suppress
from dataclasses import dataclass

from .. import advisor, console, dashboard
from ..inputs import present
from ..stream.report import dashboard as flow_report
from ..workspace import Grant, Scope, database, filename, lookup
from . import desk, discovery, health, pulse, revision, rollout, watch
from .engine import Engine, receipt
from .settings import SetupError, Site


@dataclass(frozen=True)
class Review:
    token: str
    valid_until: float
    revision: str
    ingress: str
    previous: str
    target: str
    analysis: dict | None


class Panel(console.Console):
    def __init__(self, site: Site, access=None, local_key=None):
        self.site = site
        self.plans: dict[str, Review] = {}
        self.notices: dict[str, str] = {}
        scope = Scope(project=site.config.project, environment=site.config.environment)
        default = console.Access(grants=[Grant(**scope.model_dump(), actor="owner", role="owner")])
        if access and local_key:
            raise ValueError("Ambiguous credentials")
        with site.lock():
            super().__init__(
                rollout.storage(site), access or default, single=scope, local_key=local_key
            )

    def verify(self, grant, sid):
        if present(filename(self.state)):
            with database(self.state) as db:
                if lookup(db, grant) != sid:
                    raise PermissionError("Changed scope")

    def exchange(self, session, *, create=None, message=None, consume=False):
        with self.lock:
            now = time.monotonic()
            valid = {s.csrf for s in self.sessions.values() if s.expiry > now}
            if session.csrf not in valid:
                raise PermissionError("Expired")
            self.plans = {k: v for k, v in self.plans.items() if k in valid and v.valid_until > now}
            self.notices = {k: v for k, v in self.notices.items() if k in valid}
            if create:
                self.plans[session.csrf] = create
            if message:
                self.notices[session.csrf] = message
            if consume:
                return self.plans.pop(session.csrf, None)
            return self.plans.get(session.csrf), self.notices.pop(
                session.csrf, ""
            ) if not message else ""

    def view(self, session, path):
        try:
            with self.site.lock():
                sid, grant = next(iter(self.grants[session.user].items()))
                self.verify(grant, sid)
                if path == console.PREFIX:
                    return self.overview(session, sid, grant)
                match = re.fullmatch(r"/console/(flow|advice)/(web|onion)", path)
                if not match:
                    return super().view(session, path)
                action, ingress = match.groups()
                if ingress not in self.site.config.listeners:
                    raise PermissionError("Out of scope")
                if action == "advice":
                    return advisor.render(advisor.explain(self.state, grant, ingress))
                return self.flow(ingress)
        except (SetupError, *health.ERRORS, sqlite3.Error) as exc:
            if isinstance(exc, (PermissionError, ValueError)):
                raise
            raise OSError("Unavailable") from exc

    def runtime(self):
        revision.require_idle(self.site)
        active = receipt(self.site)
        if not active or active.config != self.site.config or not watch.wanted(self.site):
            raise SetupError("Проверьте настройки и запустите panicless up.")
        engine = Engine(self.site)
        engine.connect()
        return engine, active

    def flow(self, ingress):
        engine, active = self.runtime()
        ports = engine.ports(active, ingress)
        if "observer" not in ports:
            raise SetupError("Наблюдатель ещё не доступен.")
        _, snapshot = health.snapshot(ports["observer"])
        if snapshot.state.scope != active.scope(ingress):
            raise PermissionError("Changed stream")
        return flow_report(
            snapshot,
            project=active.config.project,
            build=active.cycle.build if active.cycle else "До первого выпуска",
            generic=not active.config.application.example,
        )

    def overview(self, session, sid, grant):
        site = self.site
        active = receipt(site)
        running = bool(
            active
            and active.config == site.config
            and watch.wanted(site)
            and not revision.read(site).pending
        )
        head = rollout.latest(site)
        entry = dashboard.snapshot(self.state, [grant])["projects"][0] if head else None
        compatible = rollout.matches(head, active.cycle if active else None)
        proposal, notice = self.exchange(session)
        return desk.render(
            now=int(time.time()),
            config=site.config,
            grant=grant,
            sid=sid,
            csrf=session.csrf,
            selected=active,
            running=running,
            compatible=compatible,
            entry=entry,
            book=watch.read_book(site),
            pulse=pulse.read(site, active) if running else None,
            proposal=proposal,
            notice=notice,
        )

    def action(self, session, grant, sid, path, fields):
        try:
            with self.site.lock():
                self.verify(grant, sid)
                if path not in (
                    "/console/measure",
                    "/console/preview",
                    "/console/confirm",
                    "/console/cancel",
                ):
                    return super().action(session, grant, sid, path, fields)
                return self.change(session, grant, path, fields)
        except SetupError:
            self.exchange(
                session,
                message="Не удалось завершить действие. Проверьте запуск, "
                "доступность Docker и свежесть оценки. Повторите проверку входов.",
            )
            return "overview"

    def change(self, session, grant, path, fields):
        if path == "/console/measure" and not fields:
            grant.require("developer")
            engine, active = self.runtime()
            result = health.report(engine, active)
            self.exchange(
                session,
                message="Проверка входов завершена."
                if result["ok"]
                else "Проверка завершена с ошибками. Сверьте результат по каждому входу.",
            )
            return "overview"
        grant.require("owner")
        if path == "/console/preview" and fields.keys() == {"ingress", "target"}:
            target = fields["target"]
            ingress = fields["ingress"]
            if target not in desk.MODES or ingress not in self.site.config.listeners:
                raise ValueError("Unknown mode")
            self.exchange(session, consume=True)
            engine, active = self.runtime()
            previous = active.policy(ingress).mode
            if previous == target and target in ("learn", "observe"):
                self.exchange(session, message="Этот режим уже выбран. Изменений нет.")
                return "overview"
            info = (
                discovery.inspect(engine, active, ingress, target)
                if target in ("protect", "strict")
                else None
            )
            self.exchange(
                session,
                create=Review(
                    secrets.token_urlsafe(24),
                    time.monotonic() + 120,
                    pulse.identity(self.site, active),
                    ingress,
                    previous,
                    target,
                    info,
                ),
            )
            return "operation"
        if path not in ("/console/confirm", "/console/cancel") or fields.keys() != {"token"}:
            raise ValueError("Unknown action")
        plan = self.exchange(session, consume=True)
        if (
            not plan
            or not fields["token"].isascii()
            or not secrets.compare_digest(fields["token"], plan.token)
        ):
            raise PermissionError("No current preview")
        if path == "/console/cancel":
            self.exchange(session, message="Изменение отменено.")
            return "overview"
        approval = plan.analysis["review"] if plan.analysis else None
        if plan.analysis and not approval:
            raise PermissionError("No data")
        engine, active = self.runtime()
        if (
            plan.valid_until <= time.monotonic()
            or pulse.identity(self.site, active) != plan.revision
        ):
            self.exchange(session, message="Конфигурация или выпуск изменились. Сравните заново.")
            return "overview"
        discovery.choose(engine, active, plan.ingress, plan.target, approval)
        self.exchange(
            session,
            message=f"{plan.ingress.capitalize()} · включён режим "
            f"«{desk.MODES[plan.target]}». Проверка входа пройдена.",
        )
        return "overview"


def run(args):
    if args.port and not 1024 <= args.port <= 65535:
        raise SetupError("Укажите порт от 1024 до 65535 или 0.")
    key = None
    if not args.access and not os.environ.get("PANICLESS_LOGIN_OWNER"):
        if args.json or not sys.stdout.isatty():
            raise SetupError("Задайте PANICLESS_LOGIN_OWNER или запустите panel в терминале.")
        key = secrets.token_urlsafe(32)
    app = Panel(Site(args.config), args.access, key)
    with console.Server(app, args.port) as server:
        url = f"http://{server.host}{console.PREFIX}"
        if args.json:
            print(json.dumps({"ok": True, "kind": "panel", "url": url}), flush=True)
        else:
            if key:
                print(f"Имя owner · Временный ключ для этого запуска {key}")
            print(url, flush=True)
        with suppress(KeyboardInterrupt):
            server.serve_forever()
    return 0
