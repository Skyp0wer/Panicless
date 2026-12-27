"""One self-contained local HTML document per report. Evidence IDs are text only."""

from html import escape

from .activity_report import render_activity
from .page import page

_ROLES = {
    "orders.export.viewer": "Просмотрщик",
    "orders.export.manager": "Менеджер",
    "booking.export.viewer": "Просмотрщик",
    "booking.export.operator": "Оператор",
}
_RESULTS = {
    "passed": ("ok", "Совпало"),
    "violation": ("bad", "Нарушение"),
    "insufficient_data": ("gap", "Нет данных"),
    "check_error": ("gap", "Ошибка теста"),
}


def _text(value: object) -> str:
    return escape(str(value))


def _label(row: dict) -> str:
    role = _ROLES.get(row["test_id"], row.get("case", row["test_id"]))
    return f"{_text(row['ingress'].capitalize())} · {_text(role)}"


def attention(report: dict, *, compact=False) -> str:
    notes = []
    rows = [r for r in report["checks"] if r["status"] != "passed"]
    if compact:
        rows.sort(key=lambda r: r["status"] != "violation")
    for row in rows:
        if row["status"] == "violation":
            detail = (
                "Приложение разрешило экспорт без права на него."
                if row["observed_decision"] == "allow"
                else "Приложение отклонило экспорт при наличии права."
            )
            source = ""
            if not compact:
                proof = " · " + _text(row["evidence_ref"]) if row.get("evidence_ref") else ""
                source = (
                    f"<br><small>Источник · <code>{_text(row['test_id'])}{proof}</code></small>"
                )
            notes.append(f'<p><b class="bad">{_label(row)}</b> · {detail}{source}</p>')
        else:
            detail = "Ошибка теста." if row["status"] == "check_error" else "Недостаточно данных."
            notes.append(f'<p><b class="gap">{_label(row)}</b> · {detail} Решение неизвестно.</p>')
    return "".join(notes)


def _summary(report: dict) -> str:
    notes = []
    actions = []
    if report.get("rollback_to"):
        notes.append(f"<p>Откат к {_text(report['rollback_to'])}. Исправление не подтверждено.</p>")
    notes.append(attention(report))
    if report["violations"]:
        actions.append("Проверьте изменения прав на экспорт для указанных ролей.")
    if report["missing"]:
        actions.append("Проверьте запуск теста и передачу результата для каждого пропуска.")
    if any(not e["closed_in"] for e in report["episodes"]):
        actions.append("Повторите проверки обеих ролей на новой сборке.")
    if actions:
        notes.append(f"<aside><b>Что сделать</b><p>{' '.join(actions)}</p></aside>")
    return "".join(notes)


def render_checks(report: dict, label: str = "checks") -> str:
    changed = {(c["ingress"], c["test_id"]) for c in report["changes"]}
    rows = []
    for row in report["checks"]:
        tone, status = _RESULTS[row["status"]]
        delta = report["previous_build"] and (row["ingress"], row["test_id"]) in changed
        source = [_text(row["test_id"])]
        if row.get("evidence_ref"):
            source.append(_text(row["evidence_ref"]))
        if row.get("junit_outcome"):
            source.append(f"JUnit {_text(row['junit_outcome'])}")
        rows.append(
            f'<tr class="result"><th scope="row">{_label(row)}</th>'
            f"<td>{_text(row['expected_decision'])} → "
            f"{_text(row['observed_decision'] or '—')}</td>"
            f'<td><b class="{tone}">{status}</b>'
            f"{'<br><small>Изменение</small>' if delta else ''}</td></tr>"
            f'<tr><td class="source" colspan="3"><code>{" · ".join(source)}</code></td></tr>'
        )
    return (
        f'<h2 id="{escape(label)}">Решения приложения</h2>'
        '<p class="meta">Роль определяет право на экспорт. '
        "allow — разрешить, deny — запретить, прочерк — нет решения.</p>"
        f'<table aria-labelledby="{escape(label)}"><thead><tr><th scope="col">Вход и роль</th>'
        '<th scope="col">План → факт</th><th scope="col">Результат</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _episodes(report: dict) -> str:
    items = []
    for episode in reversed(report["episodes"]):
        closed = episode["closed_in"]
        previous = episode["previous_id"]
        period = f"Открыт в {_text(episode['opened_in'])}"
        if closed:
            period += f" · Закрыт в {_text(closed)}"
        if previous:
            period += f" · Повтор эпизода №{_text(previous)}"
        items.append(f"<p><b>№{_text(episode['id'])} · {_label(episode)}</b><br>{period}</p>")
    return "".join(items) or "<p>Эпизодов нет.</p>"


def _routes(report: dict) -> str:
    routes = report.get("transport", {})
    if not routes:
        return ""
    descriptions = {
        "local-http": "Локальный HTTP через прокси",
        "isolated-tor": "Клиент и onion-сервис в изолированной сети Tor",
        "simulation": "Локальная имитация, транспорт не проверялся",
        "unavailable": "Вход недоступен",
        "unknown": "Нет свидетельства о транспорте",
    }
    parts = ["<h2>Проверенные входы</h2>"]
    for ingress, data in routes.items():
        label = "Публичный TLS · Неприменимо по настройке проекта."
        if data["public_tls"] == "insufficient_data":
            label = "Требование проекта · нет подтверждения TLS."
        elif data["public_tls"] == "passed":
            label = "Проверка TLS пройдена."
        elif data["public_tls"] == "violation":
            label = "Проверка TLS не пройдена."
        parts.append(
            f"<p><b>{_text(ingress.capitalize())}</b> · "
            f"{descriptions[data['route']]}<br><small>{label}</small></p>"
        )
    return "".join(parts)


def waf_evidence(report: dict) -> dict:
    if report.get("waf") not in {"verified", "partial"}:
        return {}
    if evidence := report.get("waf_by_ingress"):
        return evidence
    if old := report.get("waf_evidence"):
        return {old["ingress"]: old}
    return {}


def _waf_summary(report: dict) -> str:
    evidence = waf_evidence(report)
    if not evidence:
        return "Контроль WAF · нет подтверждений"
    profiles = dict.fromkeys(c["ingress"] for c in report["checks"])
    parts = [
        f"{_text(ingress.capitalize())} — {'пройден' if ingress in evidence else 'нет данных'}"
        for ingress in profiles
    ]
    return "Контроль WAF · " + " · ".join(parts)


def _waf(report: dict) -> str:
    evidence = waf_evidence(report)
    if not evidence:
        return "<p>Нет данных о работе WAF. Проверены только результаты приложения.</p>"
    text = [
        "<p>При отказе прокси (deny) приложение не принимало решения. "
        "Счётчик показывает число обращений к приложению до и после контрольного запроса.</p>"
    ]
    for ingress in dict.fromkeys(c["ingress"] for c in report["checks"]):
        if ingress in evidence:
            text.append(_waf_table(evidence[ingress]))
        else:
            text.append(f"<p>{_text(ingress.capitalize())} · Нет данных о работе WAF.</p>")
    return "".join(text)


def _waf_table(waf: dict) -> str:
    rows = []
    for control in waf["controls"]:
        rows.append(
            f'<tr><th scope="row">{_text(control["policy"])}'
            f"<code>{_text(control['id'])}</code></th>"
            f"<td>{_text(control['decision'])} · HTTP {_text(control['status'])}</td>"
            f"<td>{_text(control['before'])} → {_text(control['after'])}</td></tr>"
        )
    ingress = _text(waf["ingress"])
    return (
        f'<h3 id="waf-{ingress}">{_text(waf["ingress"].capitalize())} · '
        f"{_text(waf['engine'])} {_text(waf['version'])}</h3>"
        f'<table aria-labelledby="waf-{ingress}"><thead><tr><th scope="col">Политика и ID</th>'
        '<th scope="col">Прокси</th><th scope="col">Счётчик</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


CONTROL_NAMES = {
    "coverage": "Получены решения по ролям",
    "nosniff": "X-Content-Type-Options · nosniff",
    "waf": "Контроль прокси",
    "transport": "Проверка входа",
    "business": "Бизнес-проверки",
    "public-tls": "Публичный TLS",
}
CONTROL_STATUS = {
    "violation": "Нарушение",
    "insufficient_data": "Мало данных",
    "passed": "Пройдено",
    "not_applicable": "Неприменимо",
}


def render_controls(report: dict) -> str:
    controls = report.get("controls")
    if not controls:
        return ""
    rows = ""
    for r in controls["results"]:
        label = CONTROL_NAMES[r["kind"]]
        group = f" · {_text(r['group'])}" if r["group"] else ""
        count = "—" if not r["minimum"] else f"{r['matched']} из {r['total']}"
        if r["total"] < r["minimum"]:
            count += f" · нужно {r['minimum']}"
        rows += (
            f'<tr><th scope="row">{label}{group}<br>{_text(r["ingress"])}</th>'
            f"<td>{count}</td><td>{CONTROL_STATUS[r['status']]}</td></tr>"
        )
    return (
        f"<h2>Проверки выпуска</h2><p>{_text(controls['id'])} · {_text(controls['version'])}</p>"
        "<table><thead><tr><th>Требование</th><th>Совпало</th><th>Итог</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def render_report(report: dict) -> str:
    """Render a persisted check_release snapshot without resolving any resource or URL."""
    project = _text(report["project"])
    previous = report["previous_build"]
    period = f"{_text(previous)} → " if previous else "Первый выпуск · "
    results = {r["status"] for r in report.get("controls", {}).get("results", [])}
    results.update(v["public_tls"] for v in report.get("transport", {}).values())
    if report["violations"]:
        title = "Нарушение прав на экспорт"
    elif any(profile["failed"] for profile in report.get("activity", {}).values()):
        title = "Есть расхождения в бизнес-проверках"
    elif "violation" in results:
        title = "Не пройдены проверки выпуска"
    elif "insufficient_data" in results:
        title = "Не все проверки подтверждены"
    elif report["missing"]:
        title = "Не все права проверены"
    else:
        title = "Права на экспорт подтверждены"
    lab = report["environment"] == "docker-lab" and any(
        c["ingress"] == "onion" for c in report["checks"]
    )
    scope = "Права · " if report.get("activity") else ""
    content = f"""<b>{project} · {_text(report["environment"])}</b>
<h1>{title}</h1>
<p class="meta">{period}{_text(report["build"])} · {_text(report["deployment"])}
 · Ревизия {_text(report["revision"])}</p>
{'<p class="meta">Onion — локальная имитация. Сеть Tor не проверялась.</p>' if lab else ""}
<div class="stats">
<b>{scope}Получено {_text(report["observed"])} из {_text(report["expected"])}</b>
<span>Совпало {_text(report["passed"])}</span>
<span>Нарушений {_text(report["violations"])}</span>
<span>Пропусков {_text(report["missing"])}</span>
</div>
<p class="meta">{_waf_summary(report)}</p>
{_summary(report)}
{render_controls(report)}
{render_activity(report)}
{render_checks(report)}
<h2>История эпизодов</h2>
{_episodes(report)}
{_routes(report)}
<h2 id="waf">Контроль прокси · WAF</h2>
{_waf(report)}
<footer>Пакет <code>{_text(report["package"])}</code>
 · Ревизия привязки {_text(report["binding_revision"])}</footer>
"""
    return page(
        f"{report['project']} · {report['build']} · Panicless",
        "Локальный отчёт",
        content,
    )
