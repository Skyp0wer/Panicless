"""One local, script-free overview of measured MyShop runs, including partial runs."""

from datetime import datetime
from html import escape

from panicless.activity_report import LABELS, change, interpretation, ratio
from panicless.page import page

from .cases import CASES
from .commerce import LARGE

STYLE = """
header div,main{width:min(54rem,91%)}
.eyebrow,.chart,.timeline{font-variant-numeric:tabular-nums}
.eyebrow{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.2rem}
h1{font-size:clamp(2rem,5vw,3rem);margin:.7rem 0}
.lead{max-width:45rem;font-size:1.04rem}
.timeline th:first-child{width:37%}
.timeline :is(td,th:not(:first-child)){text-align:center}
.timeline a{display:block;font-size:.98rem;padding:.53rem .05rem}
.timeline th,.timeline td{vertical-align:middle}
.timeline td{font-weight:600}
.chart{margin:.8rem 0;display:grid;gap:.25rem}
.chart>div{display:grid;grid-template-columns:1.25rem 1fr 6rem 7rem;align-items:center;
gap:1rem;padding:.32rem .15rem}
.chart .value{text-align:right}
.chart .no-rate{grid-column:2/-1;font-size:.86rem}
.no-rate~span{display:none}
.chart .delta{font-size:.92rem;font-weight:650}
meter{width:100%;height:1.1rem;background:none;display:block;border:0}
meter::-webkit-meter-bar{border:0;border-radius:4px;background:var(--paper)}
meter::-webkit-meter-optimum-value{background:var(--green);border-radius:4px}
.gap meter::-webkit-meter-optimum-value{background:var(--amber)}
meter::-moz-meter-bar{background:var(--green)}
.gap meter::-moz-meter-bar{background:var(--amber)}
.receipt{border-bottom:1px solid var(--rule);padding:.6rem 0}
.receipt:last-child{border-bottom:0}
details+details{border-top:none;margin-top:0}
@media(max-width:35rem){
    .eyebrow small{font-size:.8rem}
    .lead{font-size:.96rem}
    .chart>div{grid-template-columns:.75rem 1fr 4rem 5.5rem;gap:.45rem}
    .chart .value,.chart .delta{font-size:.81rem}
    .timeline a{font-size:.89rem}
    .timeline th:first-child{width:40%}
    .timeline th,.timeline td{padding:.45rem .13rem}
}
"""


def overview(info: dict) -> dict:
    timeline = {}
    for build, proof in info["builds"].items():
        activity = proof["activity"]
        total = len(activity["window"]["checks"])
        ordinary = [c for c in proof["cases"] if c["group"] == "ordinary"]
        timeline[build] = {
            "transactions": proof["transactions"],
            "access_violations": proof["violations"],
            "checks_passed": total - len(activity["failed"]),
            "checks_total": total,
            "deviations": [
                k for k, m in activity["analysis"].items() if m["status"] == "deviation"
            ],
            "limited": [
                k for k, m in activity["analysis"].items() if m["status"] == "insufficient_data"
            ],
            "crs_blocks": sum(r["action"] == "crs_block" for r in proof["cases"]),
            "parser_blocks": sum(r["action"] == "body_parser" for r in proof["cases"]),
            "ordinary_passed": sum(r["met"] is True for r in ordinary),
            "ordinary_total": len(ordinary),
            "unexpected": [r["case"] for r in proof["cases"] if r["met"] is False],
        }
    return {
        "result": ("matched", "mismatch", "incomplete")[info["exit"]],
        "transactions": sum(r["transactions"] for r in timeline.values()),
        "latest_completed": next(reversed(timeline), None),
        "timeline": timeline,
    }


def _verdict(info: dict) -> tuple[str, str, str]:
    if info["exit"] == 2:
        return (
            "gap",
            "Проверка не завершена",
            f"Не удалось подтвердить этап «{escape(info['stage'])}». "
            "Вывод о защите пока сделать нельзя.",
        )
    if info["exit"] == 1:
        return (
            "bad",
            "Есть расхождения",
            "Сравните результаты сборок с заданными ожиданиями. "
            "До разбора расхождений вывод о восстановлении защиты делать рано.",
        )
    return (
        "ok",
        "Ошибка доступа исправлена",
        "В сборке B просмотрщик получил выгрузку при включённом WAF. "
        "В сборке C магазин снова отказал ему, а менеджер скачал файл с проверенными заказами.",
    )


def _table(info: dict) -> str:
    timeline = info["summary"]["timeline"]
    headings = "".join(
        f'<th scope="col"><a href="{key}/report.html" aria-label="Отчёт сборки {key}">'
        f"{key}</a></th>"
        for key in "ABC"
        if key in timeline
    )
    lines = []
    for title, field, tone in [
        ("Нарушения прав", "access_violations", "bad"),
        ("Проверки покупок", "checks_passed", "bad"),
        ("Отклонения", "deviations", "gap"),
        ("Обычные запросы", "ordinary_passed", "bad"),
        ("Блокировки CRS", "crs_blocks", ""),
        ("Отказы при разборе JSON", "parser_blocks", ""),
    ]:
        cells = []
        for row in timeline.values():
            value = row[field]
            if field == "deviations" and "orders.large" in row["limited"] and not value:
                text = "Мало данных"
                warn = True
            elif field.endswith("_passed"):
                total = row[field.replace("_passed", "_total")]
                text = f"{value}/{total}"
                warn = value != total
            else:
                text = str(len(value) if isinstance(value, list) else value)
                warn = bool(value)
            cells.append(f'<td class="{tone if warn else ""}">{text}</td>')
        lines.append(f'<tr><th scope="row">{title}</th>{"".join(cells)}</tr>')
    return (
        '<h2 id="versions">Сравнение сборок</h2>'
        '<p class="meta">Выберите букву сборки, чтобы открыть подробный отчёт.</p>'
        '<table class="timeline" aria-labelledby="versions"><thead><tr>'
        f'<th scope="col">Показатель</th>{headings}</tr></thead><tbody>{"".join(lines)}</tbody>'
        "</table>"
    )


def _chart(builds: dict) -> str:
    bars = []
    for key, proof in builds.items():
        profile = proof["activity"]
        rate = profile["window"]["metrics"]["orders.large"]
        result = profile["analysis"]["orders.large"]
        tone, text = interpretation(result)
        if result["delta_pp"] is not None:
            text = change(result["delta_pp"])
        if rate["total"]:
            meter = (
                f'<meter min="0" max="{rate["total"]}" value="{rate["hits"]}" '
                f'aria-label="Доля крупных заказов в {key}">{ratio(rate)}</meter>'
            )
        else:
            meter = '<span class="no-rate">Нет подтверждённых заказов</span>'
            text = ""

        bars.append(
            f'<div class="{tone}"><b>{key}</b>{meter}'
            f'<span class="value">{ratio(rate)}</span><span class="delta">{text}</span></div>'
        )
    return (
        "<h2>Крупные заказы</h2>"
        f"<p>От {LARGE} единиц товара в одном заказе. В тестовой серии B долю таких покупок "
        "увеличивают намеренно.</p>"
        f'<div class="chart">{"".join(bars)}</div>'
        f'<p class="meta">Сравнение с A · от {profile["minimum"]} заказов в каждой выборке · '
        f"порог {profile['threshold_pp']} п. п. Отклонение требует разбора. "
        "Автоматической блокировки нет.</p>"
    )


def _details(info: dict) -> str:
    builds = info["builds"]
    panels = []
    for key, proof in builds.items():
        profile = proof["activity"]
        errors = profile["window"]["metrics"]["orders.failed"]
        failed = [escape(LABELS.get(k, k)) for k in profile["failed"]]
        notes = []
        if failed:
            notes.append(f"Не пройдены проверки — {', '.join(failed)}.")
            if "manager.csv" in profile["failed"]:
                notes.append("Сверьте выдачу CSV и заказы. Доля крупных покупок не рассчитана.")
        if errors["hits"]:
            notes.append(f"Ошибки при покупке — {ratio(errors)}.")
        if proof["business_alerts"]:
            notes.append("Есть предупреждения WAF на сценарии покупки.")
        if info["summary"]["timeline"][key]["unexpected"]:
            notes.append("Есть расхождения в проверке фильтра.")
        if notes:
            panels.append(f'<aside class="bad"><b>Сборка {key}</b><p>{" ".join(notes)}</p></aside>')
    if info["exit"] == 1:
        if not info.get("history_matches"):
            panels.append('<p class="bad">История прав расходится со сценарием A → B → C.</p>')
        if not info.get("commerce_matches") and not any(
            proof["activity"]["failed"] for proof in builds.values()
        ):
            panels.append('<p class="bad">Сверьте состав покупок с условиями теста.</p>')
    return "".join(panels)


FILTER_LABELS = {
    "application": "магазин",
    "edge_asset": "файл прокси",
    "crs_block": "CRS",
    "body_parser": "разбор JSON",
    "unclassified": "не определено",
}


def _filter(builds: dict) -> str:
    entries = []
    for i, case in enumerate(CASES):
        groups = {}
        for key, proof in builds.items():
            row = proof["cases"][i]
            rules = ", ".join(str(n) for n in row["rules"])
            result = f"{row['status']} · {FILTER_LABELS[row['action']]}"
            if rules:
                result += f" · {rules}"
            if row["met"] is False:
                result += " · расхождение"
            groups.setdefault(result, []).append(key)
        lines = "<br>".join(f"{', '.join(keys)} · {text}" for text, keys in groups.items())
        entries.append(
            f'<div class="receipt"><b>{escape(case.label)}</b><br><small>{lines}</small></div>'
        )
    return (
        "<details><summary>Решения WAF и приложения</summary>"
        "<p>Обычные запросы, правила CRS и разбор JSON сверены с журналами прокси и "
        "поступлениями в магазин. Для кода витрины проверена сумма файла на прокси. "
        "Контрольная серия 200 → 403 → 200 учтена отдельно.</p>"
        f"{''.join(entries)}</details>"
    )


def render_protection(info: dict) -> str:
    builds = info["builds"]
    tone, title, note = _verdict(info)
    moment = datetime.fromisoformat(info["at"]).strftime("%d.%m.%Y · %H:%M UTC")
    count = info["summary"]["transactions"]
    current = " · Сборка C" if info["exit"] == 0 else ""
    body = (
        f'<div class="eyebrow"><b>MyShop · Web{current}</b><small>{moment}</small></div>'
        f'<h1 class="{tone}">{title}</h1><p class="lead">{note}</p>'
    )
    if builds:
        body += _details(info) + _table(info) + _chart(builds)
        body += (
            "<aside><b>Как читать результат</b><p>На каждую сборку приходится одна "
            "проверка выгрузки у просмотрщика. Этого мало для статистики. "
            "Для фиксации нарушения хватает одной подтверждённой выдачи CSV без права.</p></aside>"
            "<h2>Подтверждения</h2>" + _filter(builds)
        )
    body += (
        f"<footer>Сверено запросов — {count} · {escape(info['engine'])} · Изолированный MyShop."
        " Результат относится к проверенным сценариям. Данные и номера операций — в "
        "<code>defense.json</code>.</footer>"
    )
    return page("Защита MyShop · Panicless", "Сводка защиты", body, styles=STYLE)


def activity_markdown(info: dict) -> list[str]:
    lines = [
        "",
        "## Покупки и отклонения",
        "",
        "| Сборка | Бизнес-проверки | Крупные заказы | Ошибки покупок | Изменение к A |",
        "|---|---:|---:|---:|---|",
    ]
    for key, proof in info["builds"].items():
        row = info["summary"]["timeline"][key]
        profile = proof["activity"]
        metrics = profile["window"]["metrics"]
        result = profile["analysis"]["orders.large"]
        _, status = interpretation(result)
        if result["delta_pp"] is not None:
            status += f" · {change(result['delta_pp'])}"
        lines.append(
            f"| {key} | {row['checks_passed']}/{row['checks_total']} | "
            f"{ratio(metrics['orders.large'])} | {ratio(metrics['orders.failed'])} | {status} |"
        )
    for key, proof in info["builds"].items():
        failed = proof["activity"]["failed"]
        if failed:
            names = ", ".join(LABELS[k] for k in failed)
            lines.extend(["", f"Сборка {key} · не пройдены проверки — {names}."])
    lines += [
        "",
        f"Крупный заказ содержит от {LARGE} единиц. В B увеличение доли задано для теста. "
        f"Эталон A фиксирован. Минимум на выборку — {profile['minimum']}, "
        f"порог — {profile['threshold_pp']} п. п. Единичное решение об экспорте проверяется "
        "по правилу доступа. Данных для оценки частоты выдачи CSV мало.",
        "",
        "[Открыть сводку защиты](protection.html)",
    ]
    return lines
