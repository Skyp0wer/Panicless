"""Foreground local supervisor. One lock per pass, no execution of inbox content."""

import os
import sqlite3
import time
from hashlib import sha256
from heapq import nsmallest
from http.client import HTTPException
from typing import Literal

from pydantic import Field

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..models import Record
from ..stream.signals import Timestamp
from . import profiles, revision
from .engine import Engine, activate, receipt
from .health import report
from .jobs import KEY
from .rollout import apply, decision, latest, matches
from .settings import SetupError, Site, encode, fingerprint, private_dir, save_file

type Flag = Literal[
    "gateway",
    "application",
    "control",
    "events",
    "storage",
    "drift",
    "roles",
    "incomplete",
    "transition",
    "unavailable",
    "pending",
    "rejected",
    "stopped",
]
type Component = Literal["web", "onion", "service"]
TTL = 120
MESSAGES = {
    "gateway": "Нет локального входа",
    "application": "Нет ответа приложения",
    "control": "Не подтверждён запрет WAF",
    "events": "Прерван поток наблюдения",
    "storage": "Не подтверждена запись профиля",
    "drift": "Есть отклонение трафика",
    "roles": "Решение приложения не соответствует правам",
    "incomplete": "Не хватает проверок",
    "transition": "Смена выпуска не подтверждена",
    "unavailable": "Не удалось проверить сервис",
    "pending": "Ожидают результаты выпуска",
    "rejected": "Запись очереди отклонена",
    "stopped": "Автоматический запуск отключён",
}


class Notice(Record):
    at: Timestamp
    component: Component
    flag: Flag
    state: Literal["open", "resolved"]


class RecordBook(Record):
    at: Timestamp = 0
    next_by: int = Field(default=0, ge=0)
    cycles: int = Field(default=0, ge=0)
    last_repair: int = Field(default=0, ge=0)
    active: dict[Component, list[Flag]] = Field(default_factory=dict)
    history: list[Notice] = Field(default_factory=list, max_length=100)

    def update(self, current: dict, when: int, interval: int):
        changes = []
        for component in ("web", "onion", "service"):
            old = set(self.active.get(component, []))
            new = set(current.get(component, []))
            # Unknown component health is not proof of recovery.
            unknown = set(current.get("service", [])) & {"stopped", "unavailable"}
            if unknown:
                new |= old - {"pending", "rejected", "stopped", "unavailable"}
            if component != "service" and ("events" in new or "storage" in new):
                new |= old & {"drift", "roles"}
            for flag in sorted(old ^ new):
                changes.append(
                    Notice(
                        at=when,
                        component=component,
                        flag=flag,
                        state="open" if flag in new else "resolved",
                    )
                )
            self.active[component] = sorted(new)
        self.at = when
        self.cycles += 1
        self.next_by = when + max(TTL, interval * 3)
        self.history = (self.history + changes)[-100:]
        return changes


def read_book(site: Site):
    path = site.data / "service.json"
    if not present(path):
        return RecordBook()
    return RecordBook.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))


def store_switch(site: Site, enabled: bool):
    save_file(site.data / "desired.json", encode({"running": enabled}))


def wanted(site: Site):
    if profiles.awaiting_hydration(site):
        return False
    file = site.data / "desired.json"
    if not present(file):
        # Older installations had no switch. A restored site always has one.
        return not present(site.data / "profiles-restored.json")
    data = unique_json(read_input(file))
    return isinstance(data, dict) and set(data) == {"running"} and data["running"] is True


def rejected(site):
    return sorted(private_dir(site.data / "rejected").iterdir())


def disposition(site, paths):
    if not paths or any(not KEY.fullmatch(p.name) for p in paths):
        return None
    entries = [(p.name, sha256(read_input(p, CONFIG_LIMIT)).hexdigest()) for p in paths]
    return fingerprint([site.project, entries])[:20]


def status(site: Site, *, ack=None):
    files = rejected(site)
    approval = disposition(site, files)
    if ack is not None:
        if not approval or ack != approval:
            raise SetupError("Сверьте список отклонённых записей.")
        for path in files:
            os.replace(path, private_dir(site.data / "reviewed") / path.name)
        files = []
        approval = None
    book = read_book(site)
    now = int(time.time())
    return dict(
        ok=True,
        kind="journal",
        project=site.config.project,
        at=book.at,
        rejected=len(files),
        review=approval,
        recent=bool(book.at and book.at <= now <= book.next_by),
        active=book.active,
        cycles=book.cycles,
        notices=[n.model_dump() for n in book.history],
    )


def evaluate(health, head, deployment):
    service = []
    result = {"service": service}
    if not matches(head, deployment.cycle):
        service.append("transition")
    if head and decision(head):
        service.append("roles" if decision(head) == 1 else "incomplete")
    for item in health["listeners"]:
        row = [
            k
            for k in ("gateway", "application", "control", "events", "storage")
            if item[k] is False
        ]
        if item.get("open_alert"):
            row.append("drift")
        if item.get("conflicts"):
            row.append("roles")
        result[item["ingress"]] = row
    return result


def tick(site: Site, *, interval=30, repair=False):
    book = read_book(site)
    pending = private_dir(site.data / "pending")
    flags = {"service": []}
    finished = 0
    repaired = False
    queued_error = False
    current = None
    active = None
    engine = Engine(site)
    try:
        active = receipt(site)
        if active is None or not wanted(site):
            flags["service"].append("stopped")
        else:
            revision.require_idle(site)
            engine.connect()
            health = report(engine, active)
            # Repair only a missing component in the current, owner-selected installation.
            missing = any(len(row["ports"]) < 2 for row in health["listeners"])
            if repair and missing and int(time.time()) - book.last_repair >= TTL:
                book.last_repair = int(time.time())
                activate(engine, active)
                repaired = True
                health = report(engine, active)
            if health["ok"]:
                with os.scandir(pending) as entries:
                    queue = nsmallest(8, (e.name for e in entries))
                for name in queue:
                    path = pending / name
                    try:
                        apply(engine, active, path)
                        finished += 1
                    except ValueError:
                        queued_error = True
                        if KEY.fullmatch(path.name) and not path.is_symlink() and path.is_file():
                            os.replace(path, private_dir(site.data / "rejected") / path.name)
                        # Avoid accepting a later record in the same pass after a bad predecessor.
                        break
                    active = receipt(site)
                if finished:
                    health = report(engine, active)
            current = latest(site)
            flags = evaluate(health, current, active)
    except (OSError, ValueError, SetupError, HTTPException, sqlite3.Error):
        flags["service"].append("unavailable")
    with os.scandir(pending) as entries:
        remaining = sum(1 for _ in entries)
    with os.scandir(private_dir(site.data / "rejected")) as entries:
        has_rejected = next(entries, None) is not None
    if remaining:
        flags["service"].append("pending")
    if queued_error or has_rejected:
        flags["service"].append("rejected")
    changes = book.update(flags, int(time.time()), interval)
    save_file(site.data / "service.json", encode(book.model_dump()))
    return dict(
        ok=not any(book.active.values()),
        kind="watch",
        project=site.config.project,
        at=book.at,
        cycles=book.cycles,
        pending=remaining,
        processed=finished,
        repaired=repaired,
        deployment=current["deployment"] if current else None,
        active=book.active,
        notices=[n.model_dump() for n in changes],
    )


def run(args, output):
    if not 1 <= args.interval <= 3600 or (
        args.cycles is not None and not 1 <= args.cycles <= 10000
    ):
        raise SetupError("Проверьте интервал и число проходов.")
    limit = 1 if args.once else args.cycles
    count = 0
    try:
        while limit is None or count < limit:
            site = Site(args.config)
            try:
                with site.lock():
                    result = tick(site, interval=args.interval, repair=args.repair)
            except SetupError:
                if limit == 1:
                    raise
                result = dict(ok=False, kind="watch", error="Установка занята или недоступна.")
            count += 1
            if limit is None:
                output(result, args.json)
            if count != limit:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        return 130
    output(result, args.json)
    return 0 if result["ok"] else 2


def display(result):
    print(
        result["project"]
        + " · "
        + (
            "последняя проверка прошла"
            if result["ok"] and result["kind"] == "watch"
            else "журнал наблюдения"
        )
    )
    if result["kind"] == "journal" and not result["recent"]:
        print("Нет свежей отметки наблюдателя. Проверьте запуск watch.")
    if result.get("review"):
        print(
            f"Отклонено {result['rejected']}. Проверьте записи в rejected, затем "
            f"используйте journal --acknowledge {result['review']}."
        )
    if result["kind"] == "watch":
        print(f"Обработано {result['processed']} · в очереди {result['pending']}")
    for source, flags in result["active"].items():
        for flag in flags:
            print(f"  {source} · {MESSAGES[flag]}")
    for item in result["notices"][-10:]:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(item["at"]))
        state = "проблема" if item["state"] == "open" else "снято"
        print(f"  {stamp} UTC · {item['component']} · {state} · {MESSAGES[item['flag']]}")
