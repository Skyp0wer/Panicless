"""Static local discovery and review, without URL fetching or automatic authorization."""

import re
from pathlib import Path
from typing import get_args

from ..inputs import CONFIG_LIMIT, read_input, unique_json
from ..sdk import OPERATION
from ..stream.monitor import Snapshot
from ..stream.survey import Observed, Survey
from . import revision
from .engine import Engine, activate
from .health import ERRORS, live, report, snapshot
from .mode import Policy, eligible, operations
from .routes import Bindings, Method, Route, reserved
from .settings import Installation, SetupError, encode, fingerprint, save_file

SAFE_STATIC = re.compile(r"/(?:[a-zA-Z][a-zA-Z0-9_-]{0,36}(?:/[a-zA-Z][a-zA-Z0-9_-]{0,36})*)?")
MAX_AGE = 3600


def hint(method, path):
    end = path.rsplit("/", 1)[-1].lower()
    if method == "GET":
        if end in ("download", "export"):
            return "export"
        if end in ("me", "session"):
            return "session"
        if path == "/":
            return "home"
        return "list" if end.endswith("s") else "read"
    if method == "POST":
        if end in ("session", "login"):
            return "login"
        if end == "logout":
            return "logout"
    return "write"


def extract(source: Path, out: Path, health: str = "/health") -> dict:
    raw = unique_json(read_input(source, CONFIG_LIMIT))
    if (
        not isinstance(raw, dict)
        or not isinstance(raw.get("openapi"), str)
        or not re.fullmatch(r"3\.[012]\.[0-9]{1,3}", raw["openapi"])
        or not isinstance(raw.get("paths"), dict)
    ):
        raise SetupError("Нужен локальный JSON OpenAPI 3 с разделом paths.")
    routes = []
    skipped = 0
    for path, methods in sorted(raw["paths"].items()):
        # Do not dereference $ref, servers, callbacks, examples, tokens or user identifiers.
        if (
            not SAFE_STATIC.fullmatch(path)
            or len(path) > 144
            or path == health
            or reserved(path)
            or not isinstance(methods, dict)
            or "$ref" in methods
        ):
            skipped += 1
            continue
        for verb, op in sorted(methods.items()):
            method = verb.upper()
            if method not in get_args(Method.__value__):
                continue
            if not isinstance(op, dict) or "$ref" in op or len(routes) >= 128:
                skipped += 1
                continue
            name = op.get("operationId")
            if not isinstance(name, str) or not OPERATION.fullmatch(name):
                name = "route." + method.lower() + "-" + fingerprint([method, path])[:10]
            routes.append(
                Route(operation=name, method=method, path=path, action=hint(method, path))
            )
    if not routes:
        raise SetupError("Нет подходящих статических маршрутов. Составьте привязку вручную.")
    bindings = Bindings(routes=routes)
    save_file(out, encode(bindings.model_dump()), create=True)
    return dict(ok=True, kind="discover", routes=len(routes), skipped=skipped, activated=False)


def assess(
    config: Installation, ingress: str, s: Snapshot, target: str, *, scope: str | None = None
):
    if (
        target not in ("protect", "strict")
        or ingress not in config.listeners
        or s.state.scope != (scope or config.scope(ingress))
    ):
        raise ValueError("Invalid review scope")
    survey = s.state.survey or Survey()
    group = operations(config)
    if any(int(i) > len(group.routes) for i in survey.actions):
        raise SetupError("История не соответствует привязкам приложения.")
    listing = []
    approved = []
    for i, r in enumerate(group.routes, 1):
        stat = survey.actions.get(str(i), Observed())
        roles = sorted(r.roles)
        if any(int(n) > len(roles) for n in stat.roles):
            raise SetupError("История не соответствует ожидаемым ролям.")
        counts = {key: stat.roles.get(str(n), 0) for n, key in enumerate(roles, 1)}
        proof = stat.protect if target == "protect" else stat.strict
        if not eligible(group, r):
            reason = "not_applicable"
        elif s.mode == "observe":
            reason = "learning_off"
        elif stat.mismatched:
            reason = "role_conflict"
        elif proof.unsafe:
            reason = "possible_false_positive"
        elif not stat.allowed or not stat.denied or not proof.stopped:
            reason = "need_sample"
        elif proof.last and not 0 <= s.at - proof.last <= MAX_AGE:
            reason = "expired"
        elif s.state.open_alert or survey.recovering or not stat.fresh_allow or not proof.last:
            reason = "unreliable"
        else:
            approved.append(i)
            reason = "review"
        listing.append(
            dict(
                operation=r.operation,
                action=r.action,
                seen=stat.total,
                roles=counts,
                allowed=stat.allowed,
                denied=stat.denied,
                conflicts=stat.mismatched,
                paused=stat.paused,
                would_pause=proof.stopped,
                unsafe=proof.unsafe,
                reason=reason,
            )
        )
    live_sample = s.delivery == "live" and s.sequenced and s.storage_ok
    if not live_sample:
        approved = []
    evidence = [
        (k, v.model_dump()) for k, v in sorted(survey.actions.items()) if int(k) in approved
    ]
    digest = fingerprint([s.state.scope, s.started, s.mode, target, approved, evidence])[:20]
    return dict(
        ok=live_sample,
        kind="insights",
        project=config.project,
        ingress=ingress,
        current=s.mode,
        target=target,
        unbound=survey.unbound,
        hours_utc=survey.hours,
        operations=listing,
        approved=approved,
        review=digest if approved else None,
    )


def inspect(engine: Engine, deployment, ingress: str, target: str):
    config = deployment.config
    if engine.site.config != config or ingress not in config.listeners:
        raise SetupError("Сверьте вход и примените настройки через up.")
    ports = engine.ports(deployment, ingress)
    if set(ports) != {"gateway", "observer"}:
        raise SetupError("Проверьте оба сервиса через doctor.")
    try:
        _, s = snapshot(ports["observer"])
    except ERRORS as exc:
        raise SetupError("Нет текущих данных. Проверьте наблюдение через doctor.") from exc
    if not live(s, config, ingress, deployment.policy(ingress), deployment.scope(ingress)):
        raise SetupError("Для рекомендации нужен текущий подтверждённый поток.")
    return assess(config, ingress, s, target, scope=deployment.scope(ingress))


def choose(engine, previous, ingress: str, target: str, review: str | None):
    c = previous.config
    if engine.site.config != c or ingress not in c.listeners:
        raise SetupError("Вход не настроен или конфигурация изменилась.")
    confirm = None
    if target in ("observe", "learn"):
        if review:
            raise SetupError("Для отключения правил код не нужен.")
        policy = Policy(mode=target)
    else:

        def confirm():
            analysis = inspect(engine, previous, ingress, target)
            if not analysis["review"] or analysis["review"] != review:
                raise SetupError(
                    "Сначала проверьте актуальную оценку через insights и укажите --approve."
                )
            return analysis["approved"]

        policy = Policy(mode=target, approved=confirm(), review=review)
    policy.check(c)
    if previous.routed:
        updated = revision.with_policy(previous, ingress, policy)
        result = revision.switch(engine, previous, updated, ingress=ingress, confirm=confirm)
        return {**result, "kind": "mode", "changed": ingress}
    updated = previous.model_copy(update={"policies": {**previous.policies, ingress: policy}})
    activate(engine, updated)
    try:
        result = report(engine, updated)
        row = next(i for i in result["listeners"] if i["ingress"] == ingress)
        if not row["ok"]:
            raise SetupError("Проверка режима не прошла. Восстанавливаем прежнюю политику.")
    except (OSError, ValueError, SetupError):
        activate(engine, previous)
        raise
    return {**result, "kind": "mode", "changed": ingress}


REASONS = {
    "need_sample": "мало наблюдений",
    "not_applicable": "без правила",
    "role_conflict": "расхождение прав",
    "possible_false_positive": "риск лишнего отказа",
    "unreliable": "есть разрывы или тревога",
    "review": "готово к проверке",
    "expired": "нет свежих примеров",
    "learning_off": "обучение выключено",
}


def display(result):
    if result["kind"] == "discover":
        print(f"Черновик сохранён. Маршрутов {result['routes']}, пропущено {result['skipped']}.")
        print("Проверьте категории и роли перед подключением. Ограничения не включены.")
        return
    print(f"{result['project']} · {result['ingress']} · {result['current']} → {result['target']}")
    for row in result["operations"]:
        print(
            f"{row['operation']} · запросов {row['seen']} · было бы пауз {row['would_pause']} "
            f"· риск {row['unsafe']} · {REASONS[row['reason']]}"
        )
    print(f"Без привязки {result['unbound']}. Подробности и часы UTC доступны с --json.")
    if result["review"]:
        print("Для применения после проверки используйте команду с тем же файлом настроек")
        print(
            f"panicless mode {result['target']} --ingress {result['ingress']} "
            f"--approve {result['review']}"
        )
