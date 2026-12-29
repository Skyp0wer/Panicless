"""Change the stack's verified local images independently of application releases."""

from http.client import HTTPException
from typing import Self

from pydantic import Field, model_validator

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..models import Record
from . import rolling
from .compose import Deployment
from .engine import IngressBusy, activate, receipt, verify_images
from .health import report
from .settings import Ingress, SetupError, encode, save_file

MESSAGE = "Смена образов прервана. Выполните panicless refresh --recover."
JOURNAL = "runtime-history.json"
FORWARD = "runtime-forward.json"
ERRORS = (OSError, ValueError, RecursionError, HTTPException, SetupError)


def images(base, source):
    """Rollback changes image IDs only. Never revert a mode, application release or port."""
    if base.config != source.config:
        raise SetupError("Для возврата образов нужны те же настройки установки.")
    slots = source.alternates
    if rolling.available(base, source):
        slots = (
            base.rotated(base.config.listeners)
            if rolling.replaced(base, source)
            else base.alternates
        )
    return base.model_copy(
        update={
            "images": source.images,
            "builds": source.builds,
            "alternates": slots,
            "crs": source.crs,
        }
    )


def with_policy(base, ingress, policy):
    if not base.routed or ingress not in base.config.listeners:
        raise ValueError("Invalid live policy change")
    policy.check(base.config)
    if base.policy(ingress) == policy:
        return base
    return base.model_copy(
        update={
            "policies": {**base.policies, ingress: policy},
            "alternates": base.rotated([ingress]),
        }
    )


class Change(Record):
    before: Deployment
    after: Deployment
    ingress: Ingress | None = Field(default=None, exclude_if=lambda i: i is None)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.ingress is None:
            expected = images(self.before, self.after)
        else:
            expected = with_policy(self.before, self.ingress, self.after.policy(self.ingress))
        if (
            self.before == self.after
            or not self.before.same_example(self.after)
            or expected != self.after
        ):
            raise ValueError("Invalid runtime transition")
        rolling.validate(self.before, self.after)
        return self

    def confirmed(self, result):
        if self.ingress is None:
            return result["ok"]
        return any(r["ingress"] == self.ingress and r["ok"] for r in result["listeners"])


class Journal(Record):
    previous: Deployment | None = None
    pending: Change | None = None


def read(site):
    path = site.data / JOURNAL
    if not present(path):
        # A returned legacy CLI must not try to deserialize a newer image set.
        # Its next transition, if any, always takes precedence over this fallback.
        path = site.data / FORWARD
        if not present(path):
            return Journal()
    journal = Journal.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))
    if path.name == FORWARD and (
        journal.pending or not journal.previous or not journal.previous.routed
    ):
        raise SetupError("Некорректная запись о завершённом возврате.")
    for row in (journal.previous, journal.pending and journal.pending.before):
        if row and row.config.instance != site.config.instance:
            raise SetupError("История образов относится к другой установке.")
    return journal


def save(site, journal):
    data = encode(journal.model_dump())
    if len(data) > CONFIG_LIMIT:
        raise SetupError("Слишком большой журнал обновлений.")
    path = site.data / JOURNAL
    save_file(path, data)
    if journal.previous and journal.previous.routed and not journal.pending:
        current = receipt(site)
        if current and not current.routed:
            # Pending transitions always remain in the main journal and block
            # old clients. Only a *completed* return can hide the forward image.
            path.replace(site.data / FORWARD)
            return
    # The durable main journal now supersedes the completed rollback.
    (site.data / FORWARD).unlink(missing_ok=True)


def require_idle(site):
    if read(site).pending:
        raise SetupError(MESSAGE)


def restore(engine, journal, *, enabled):
    site = engine.site
    before = journal.pending.before
    after = journal.pending.after
    online = rolling.available(before, after)
    if enabled:
        lost = []
        if online:
            lost = rolling.select(engine, after, before, recovering=True)
        else:
            activate(engine, before)
        check = report(engine, before)
        if not journal.pending.confirmed(check):
            raise SetupError("Прежние сервисы ещё не готовы. " + MESSAGE)
        if online:
            rolling.retire(engine, after, before)
        check.update(kind="refresh", change="recovered", continuous_entry=online)
        if lost:
            check.update(lost_gateway=lost)
    else:
        # An explicit down takes precedence over --recover, including after a crash.
        engine.confirm_down(before)
        save_file(site.data / "running.json", encode(before.model_dump()))
        check = dict(
            ok=True, kind="refresh", change="stopped", project=site.config.project, listeners=[]
        )
    save(site, Journal(previous=journal.previous))
    return check


def switch(
    engine, current, target, *, rollback=False, allow_rebind=False, ingress=None, confirm=None
):
    site = engine.site
    journal = read(site)
    if journal.pending:
        raise SetupError(MESSAGE)
    if current.config != site.config or (ingress is None and images(current, target) != target):
        raise SetupError("Сначала сверьте настройки и активный выпуск.")
    if not current.same_example(target):
        raise SetupError(
            "Набор образов рассчитан на другую версию MyShop. Текущая установка сохранена."
        )
    if current == target:
        return report(engine, current) | dict(kind="refresh", change="unchanged")
    if rolling.rebind(current, target) and not allow_rebind:
        raise SetupError(
            "Нужен перенос порта. Запланируйте окно обслуживания и добавьте "
            "--allow-rebind к команде refresh. Текущий вход сохранён."
        )
    online = rolling.available(current, target)
    # Keep both the last fallback and a snapshot of the current selection until
    # the active HTTP check succeeds. A hard interruption always leaves recovery data.
    verify_images(engine, current)
    verify_images(engine, target)
    journal.pending = Change(before=current, after=target, ingress=ingress)
    save(site, journal)
    try:
        if online:
            rolling.select(engine, current, target, confirm=confirm)
        else:
            activate(engine, target)
        check = report(engine, target)
        if not journal.pending.confirmed(check):
            raise SetupError("Нет подтверждения работоспособности после обновления.")
        if online:
            rolling.retire(engine, current, target)
            save_file(site.data / "previous.json", encode(current.model_dump()))
        save(site, Journal(previous=journal.previous if ingress else current))
    except ERRORS as exc:
        try:
            restored = restore(engine, journal, enabled=True)
        except ERRORS as failure:
            raise SetupError("Не удалось подтвердить возврат. " + MESSAGE) from failure
        if restored.get("lost_gateway"):
            names = ", ".join(restored["lost_gateway"])
            raise SetupError(
                f"Шлюз остановился на входе {names}. Прежние сервисы проверены и работают. "
                "Проверьте заказы, наблюдение и временные ограничения."
            ) from exc
        if isinstance(exc, IngressBusy):
            retry = (
                "Режим сохранён. Перед новой попыткой проверьте insights."
                if ingress
                else "Прежние сервисы проверены и работают. Повторите смену образов позже."
            )
            raise SetupError(f"{exc} Переключение отложено. {retry}") from exc
        if ingress:
            raise SetupError(
                "Режим не изменён. Прежняя политика проверена. Обновите оценку через insights."
            ) from exc
        raise SetupError("Новые образы не приняты. Прежние сервисы проверены и работают.") from exc
    return check | dict(
        kind="refresh", change="rollback" if rollback else "updated", continuous_entry=online
    )


def run(
    engine, current, *, enabled, build=False, recover=False, rollback=False, allow_rebind=False
):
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
    return switch(engine, current, target, rollback=rollback, allow_rebind=allow_rebind)
