"""Optional explanations of bounded aggregates. No decision or tool channel."""

import json
import os
import re
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from html import escape
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from .inputs import unique_json
from .models import Profile, Record
from .page import page
from .workspace import Grant, database, lookup, recent

type Section = Literal["access", "checks", "commerce", "history"]
type Sentence = Annotated[
    str,
    Field(
        min_length=5,
        max_length=280,
        pattern=r"^[a-zA-Zа-яА-ЯёЁ0-9 ,.!?«»()—–-]+$",
    ),
]

PROMPT = (
    "Объясни разработчику агрегаты проверки выпуска на русском языке. "
    "Предложи гипотезу и шаг проверки. Верни только JSON с двумя строками hypothesis и task "
    "до 280 символов. Без ссылок, кода, идентификаторов и команд. "
    "Не выдавай предположение за факт. Недостающие сведения остаются неизвестными."
)


class Advice(Record):
    hypothesis: Sentence
    task: Sentence

    @model_validator(mode="after")
    def plain(self) -> Self:
        if any(
            re.search(r"[a-z0-9]\.[a-z]|[a-z0-9-]{24}|[0-9]{6}", s, re.I)
            for s in (self.hypothesis, self.task)
        ):
            raise ValueError("Unexpected identifier or link")
        return self


class Provider(Record):
    mode: Literal["local", "api"]
    model: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9:./_-]{0,95}$")
    host: str = Field(default="127.0.0.1", max_length=253)
    port: int = Field(default=11434, ge=1, le=65535)
    credential: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{0,23}$")
    sections: list[Section] = Field(min_length=1, max_length=4)
    calls_per_month: int = Field(ge=1, le=10000)
    monthly_kopecks: int = Field(default=0, ge=0, le=10_000_000)
    reserve_kopecks: int = Field(default=0, ge=0, le=10_000_000)

    @model_validator(mode="after")
    def valid(self) -> Self:
        if len(set(self.sections)) != len(self.sections):
            raise ValueError("Duplicate field group")
        if self.mode == "local":
            if (
                self.host != "127.0.0.1"
                or self.credential
                or self.monthly_kopecks
                or self.reserve_kopecks
            ):
                raise ValueError("Local providers use loopback without credentials")
        elif (
            not self.credential
            or self.port != 443
            or not self.reserve_kopecks
            or self.reserve_kopecks > self.monthly_kopecks
            or not re.fullmatch(
                r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", self.host
            )
        ):
            raise ValueError("Specify a trusted provider, credential name and ceiling")
        return self


def aggregates(reports: list[dict], profile: Profile) -> dict:
    item = reports[0]
    checks = [r for r in item["checks"] if r["ingress"] == profile]
    if not checks:
        raise ValueError("Unknown observation profile")
    extras = [
        r
        for r in item.get("controls", {}).get("results", [])
        if r["ingress"] == profile and r["status"] != "not_applicable"
    ]
    activity = item.get("activity", {}).get(profile, {})
    # Do not project combined counts, report text, application names or event IDs.
    return {
        "access": {
            "passed": sum(c["status"] == "passed" for c in checks),
            "unexpected_allow": sum(
                c["status"] == "violation" and c["observed_decision"] == "allow" for c in checks
            ),
            "unexpected_deny": sum(
                c["status"] == "violation" and c["observed_decision"] == "deny" for c in checks
            ),
            "incomplete": sum(c["status"] not in ("passed", "violation") for c in checks),
        },
        "checks": {
            "proxy_confirmed": profile in item.get("waf_by_ingress", {}),
            "total": len(extras),
            "failed": sum(r["status"] == "violation" for r in extras),
            "missing": sum(r["status"] == "insufficient_data" for r in extras),
        },
        "commerce": {
            "observed": len(activity.get("window", {}).get("checks", {})),
            "failed": len(activity.get("failed", [])),
            "deviations": sum(
                a["status"] == "deviation" for a in activity.get("analysis", {}).values()
            ),
        },
        "history": {
            "prior_releases": len(reports) - 1,
            "prior_with_violation": sum(
                any(r["ingress"] == profile and r["status"] == "violation" for r in entry["checks"])
                for entry in reports[1:]
            ),
            "open": sum(
                e["ingress"] == profile and e["closed_in"] is None for e in item["episodes"]
            ),
        },
    }


def template(data: dict) -> Advice:
    access = data["access"]
    if access["unexpected_allow"]:
        return Advice(
            hypothesis="Возможно, изменилась проверка разрешения на экспорт.",
            task="Сверить привязку роли и решение приложения. Повторить обе проверки экспорта.",
        )
    if access["unexpected_deny"]:
        return Advice(
            hypothesis="Возможно, доступ ограничен и для роли с разрешением.",
            task="Проверить привязку роли и разрешённую операцию в штатном тесте.",
        )
    if data["commerce"]["failed"] or data["checks"]["failed"]:
        return Advice(
            hypothesis="Изменения могут затрагивать обработку операции или политику прокси.",
            task="Сверить расходящиеся требования с журналом приложения и контрольным отчётом.",
        )
    if access["incomplete"] or data["checks"]["missing"]:
        return Advice(
            hypothesis="Возможно, часть подтверждений ещё не поступила.",
            task="Проверить завершение тестов и передать пропущенные результаты.",
        )
    if data["commerce"]["deviations"]:
        return Advice(
            hypothesis="Изменение состава заказов может быть связано с условиями продаж.",
            task="Сопоставить доли с эталонной группой и проверить календарь акций.",
        )
    return Advice(
        hypothesis="В проверенной части сценария явных расхождений нет.",
        task="Сверить охват требований и оставшиеся открытые эпизоды.",
    )


def request_body(provider: Provider, facts: dict) -> dict:
    selected = {k: facts[k] for k in provider.sections}
    return {
        "model": provider.model,
        "stream": False,
        "max_tokens": 320,
        "messages": [
            {"role": "system", "content": PROMPT},
            {"role": "user", "content": json.dumps(selected, sort_keys=True)},
        ],
        "response_format": {"type": "json_object"},
    }


def generate(provider: Provider, body: dict, key: str) -> Advice:
    headers = {"Content-Type": "application/json"}
    if provider.mode == "api":
        headers["Authorization"] = "Bearer " + key
        conn = HTTPSConnection(provider.host, 443, timeout=8)
    else:
        conn = HTTPConnection("127.0.0.1", provider.port, timeout=8)
    with closing(conn):
        conn.request(
            "POST", "/v1/chat/completions", body=json.dumps(body).encode(), headers=headers
        )
        with conn.getresponse() as response:
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise ValueError("Provider unavailable")
            raw = response.read(32769)
            if len(raw) > 32768:
                raise ValueError("Response too large")
    doc = unique_json(raw)
    if (
        not isinstance(doc, dict)
        or type(doc.get("choices")) is not list
        or len(doc["choices"]) != 1
    ):
        raise ValueError("Invalid response")
    choice = doc["choices"][0]
    message = choice.get("message") if isinstance(choice, dict) else None
    if (
        not isinstance(message, dict)
        or message.get("role") != "assistant"
        or not isinstance(message.get("content"), str)
        or message.get("tool_calls")
        or message.get("function_call")
        or choice.get("finish_reason") != "stop"
    ):
        raise ValueError("Unexpected model output")
    text = message["content"]
    if key and key in text:
        raise ValueError("Invalid reply")
    return Advice.model_validate(unique_json(text))


SCHEMA = """
CREATE TABLE IF NOT EXISTS explanations (
    scope INTEGER NOT NULL REFERENCES scopes(id), month TEXT NOT NULL, lookup TEXT NOT NULL,
    reserved INTEGER NOT NULL, status TEXT NOT NULL, answer TEXT,
    PRIMARY KEY (scope, month, lookup)
);
"""


def explain(
    state: Path,
    actor: Grant,
    ingress: Profile,
    provider: Provider | None = None,
    consent: str | None = None,
) -> dict:
    with database(state) as db:
        scope = lookup(db, actor)
        reports = recent(db, scope, limit=11)
    if not reports:
        raise ValueError("Missing reports")
    facts = aggregates(reports, ingress)
    result = {
        "ingress": ingress,
        "build": reports[0]["build"],
        "revision": reports[0]["revision"],
        "source": "template",
        "facts": facts,
        "advice": template(facts).model_dump(),
        "status": "offline",
    }
    if provider is None:
        return result
    actor.require("owner")
    if ingress != "web":
        return result | {"status": "private"}
    body = request_body(provider, facts)
    # Consent binds the exact provider, budget, scope and material the owner saw.
    payload = json.dumps(
        [actor.project, actor.environment, provider.model_dump(), body], sort_keys=True
    ).encode()
    receipt = sha256(payload).hexdigest()
    if consent != receipt:
        return result | {
            "status": "preview",
            "approval": receipt,
            "preview": {
                "host": provider.host,
                "port": provider.port,
                "request": body,
                "reserve_kopecks": provider.reserve_kopecks,
            },
        }
    key = ""
    if provider.mode == "api":
        key = os.environ.get(f"PANICLESS_AI_{provider.credential}_KEY", "")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{8,512}", key):
            return result | {"status": "credentials"}
    month = datetime.now(UTC).strftime("%Y-%m")
    cache = sha256(
        json.dumps([provider.mode, provider.host, provider.port, body], sort_keys=True).encode()
    ).hexdigest()
    with database(state, write=True) as db:
        if recent(db, scope, limit=11) != reports:
            return result | {"status": "stale"}
        previous = db.execute(
            "SELECT status,answer FROM explanations WHERE scope=? AND month=? AND lookup=?",
            (scope, month, cache),
        ).fetchone()
        if previous:
            if previous["status"] != "ready":
                return result | {"status": "reserved"}
            answer = Advice.model_validate_json(previous["answer"])
            return result | {
                "status": "cached",
                "source": provider.mode,
                "advice": answer.model_dump(),
            }
        used = db.execute(
            "SELECT count(*) n,coalesce(sum(reserved),0) cost "
            "FROM explanations WHERE scope=? AND month=?",
            (scope, month),
        ).fetchone()
        if used["n"] >= provider.calls_per_month or (
            provider.mode == "api"
            and used["cost"] + provider.reserve_kopecks > provider.monthly_kopecks
        ):
            return result | {"status": "limit"}
        db.execute(
            "INSERT INTO explanations VALUES (?,?,?,?,'reserved',NULL)",
            (scope, month, cache, provider.reserve_kopecks),
        )
    # Never hold the history lock during I/O. Failed/ambiguous calls consume the reservation.
    try:
        answer = generate(provider, body, key)
    except (OSError, ValueError, HTTPException):
        return result | {"status": "unavailable"}
    with database(state, write=True) as db:
        db.execute(
            """UPDATE explanations SET status='ready',answer=?
               WHERE scope=? AND month=? AND lookup=?""",
            (answer.model_dump_json(), scope, month, cache),
        )
    return result | {"status": "ready", "source": provider.mode, "advice": answer.model_dump()}


STATUS = {
    "offline": "Сформировано на устройстве без запроса к модели.",
    "private": "Для onion доступен только локальный шаблон.",
    "preview": "Запрос ещё не отправлен. Проверьте поля и получателя в explanation.json.",
    "credentials": "Не найден подходящий ключ. Запрос не отправлен.",
    "stale": "Выпуск изменился. Обновите разбор перед отправкой.",
    "reserved": "Ранее зарезервированный запрос не подтверждён. Повтор не выполнялся.",
    "limit": "Достигнут заданный лимит. Запрос не отправлен.",
    "unavailable": "Нет корректного ответа модели. Резерв сохранён до конца месяца.",
    "cached": "Ответ взят из локального кэша. Нового запроса не было.",
    "ready": "Модель ответила. Проверьте выводы перед использованием.",
}


def render(result):
    data = result["facts"]
    access, history = data["access"], data["history"]
    note = result["advice"]
    source = {"template": "Локальный шаблон", "local": "Локальная модель", "api": "Внешняя модель"}[
        result["source"]
    ]
    return page(
        "Разбор выпуска · Panicless",
        "Разбор выпуска",
        f"""
<h1>{escape(result["build"])} · {escape(result["ingress"])}</h1>
<p class="meta">{source} · ревизия {result["revision"]}</p>
<p>{STATUS[result["status"]]}</p>
<h2>Факты</h2>
<p>Совпадений {access["passed"]}. Лишних разрешений {access["unexpected_allow"]}.
Лишних запретов {access["unexpected_deny"]}. Неполных проверок {access["incomplete"]}.</p>
<p>Открытых эпизодов {history["open"]}. Из {history["prior_releases"]} предыдущих выпусков
нарушения прав зафиксированы в {history["prior_with_violation"]}.</p>
<p>Дополнительных проверок {data["checks"]["total"]}, нарушений {data["checks"]["failed"]},
пропусков {data["checks"]["missing"]}. Успешный контроль WAF ·
{"да" if data["checks"]["proxy_confirmed"] else "нет подтверждения"}.</p>
<p>Проверено операций {data["commerce"]["observed"]}, ошибок {data["commerce"]["failed"]}.
Отклонений в долях {data["commerce"]["deviations"]}.</p>
<h2>Гипотеза</h2><p>{escape(note["hypothesis"])}</p>
<h2>Черновик задачи</h2><p>{escape(note["task"])}</p>
<footer>Сверьте гипотезу с локальным отчётом. Права и эпизоды сохранены без изменений.</footer>""",
    )
