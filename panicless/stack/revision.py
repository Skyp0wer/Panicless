"""Change the stack's verified local images independently of application releases."""

from http.client import HTTPException
from typing import Self

from pydantic import model_validator

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..models import Record
from .compose import Deployment
from .engine import activate, verify_images
from .health import report
from .settings import SetupError, encode, save_file

MESSAGE = "Смена образов прервана. Выполните panicless refresh --recover."
JOURNAL = "runtime-history.json"
ERRORS = (OSError, ValueError, RecursionError, HTTPException, SetupError)


def images(base, source):
    """Rollback changes image IDs only. Never revert a mode, application release or port."""
    if base.config != source.config:
        raise SetupError("Для возврата образов нужны те же настройки установки.")
    return base.model_copy(update={"images": source.images, "builds": source.builds})


class Change(Record):
    before: Deployment
    after: Deployment

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.before == self.after or images(self.before, self.after) != self.after:
            raise ValueError("Invalid image transition")
        return self


class Journal(Record):
    previous: Deployment | None = None
    pending: Change | None = None


def read(site):
    path = site.data / JOURNAL
    if not present(path):
        return Journal()
    journal = Journal.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))
    for row in (journal.previous, journal.pending and journal.pending.before):
        if row and row.config.instance != site.config.instance:
            raise SetupError("История образов относится к другой установке.")
    return journal


def save(site, journal):
    data = encode(journal.model_dump())
    if len(data) > CONFIG_LIMIT:
        raise SetupError("Слишком большой журнал обновлений.")
    save_file(site.data / JOURNAL, data)


def require_idle(site):
    if read(site).pending:
        raise SetupError(MESSAGE)


def restore(engine, journal, *, enabled):
    site = engine.site
    before = journal.pending.before
    if enabled:
        activate(engine, before)
        check = report(engine, before)
        if not check["ok"]:
            raise SetupError("Прежние сервисы ещё не готовы. " + MESSAGE)
        check.update(kind="refresh", change="recovered")
    else:
        # An explicit down takes precedence over --recover, including after a crash.
        engine.confirm_down(before)
        save_file(site.data / "running.json", encode(before.model_dump()))
        check = dict(
            ok=True, kind="refresh", change="stopped", project=site.config.project, listeners=[]
        )
    save(site, Journal(previous=journal.previous))
    return check


def switch(engine, current, target, *, rollback=False):
    site = engine.site
    journal = read(site)
    if journal.pending:
        raise SetupError(MESSAGE)
    if current.config != site.config or images(current, target) != target:
        raise SetupError("Сначала сверьте настройки и активный выпуск.")
    if not current.same_example(target):
        raise SetupError(
            "Набор образов рассчитан на другую версию MyShop. Текущая установка сохранена."
        )
    if current == target:
        return report(engine, current) | dict(kind="refresh", change="unchanged")
    # Keep both the last fallback and a snapshot of the current selection until
    # the active HTTP check succeeds. A hard interruption always leaves recovery data.
    verify_images(engine, current)
    verify_images(engine, target)
    journal.pending = Change(before=current, after=target)
    save(site, journal)
    try:
        activate(engine, target)
        check = report(engine, target)
        if not check["ok"]:
            raise SetupError("Нет подтверждения работоспособности после обновления.")
        save(site, Journal(previous=current))
    except ERRORS as exc:
        try:
            restore(engine, journal, enabled=True)
        except ERRORS as failure:
            raise SetupError("Не удалось подтвердить возврат. " + MESSAGE) from failure
        raise SetupError("Новые образы не приняты. Прежние сервисы проверены и работают.") from exc
    return check | dict(kind="refresh", change="rollback" if rollback else "updated")


def run(engine, current, *, enabled, build=False, recover=False, rollback=False):
    site = engine.site
    journal = read(site)
    if current.config != site.config:
        raise SetupError("Верните настройки запущенной установки перед сменой образов.")
    if recover:
        if not journal.pending or current not in (journal.pending.before, journal.pending.after):
            raise SetupError("Нет подходящей прерванной смены образов.")
        return restore(engine, journal, enabled=enabled)
    if journal.pending:
        raise SetupError(MESSAGE)
    if not enabled:
        raise SetupError("Установка остановлена. Выполните up.")
    if rollback:
        if not journal.previous:
            raise SetupError("Для этой установки ещё нет предыдущей версии образов.")
        target = images(current, journal.previous)
    else:
        target = engine.prepare(offline=not build, keep_example=True)
    return switch(engine, current, target, rollback=rollback)
