"""One renderer for the read-only local monitor and offline snapshots."""

from datetime import UTC, datetime
from html import escape

from ..page import page
from .model import ONION_SCOPE, SIZE, WARMUP, Change, Window
from .monitor import IDLE, Snapshot, Timing
from .signals import METRICS

LABEL = {
    "home": "Витрина",
    "catalog": "Каталог",
    "session": "Проверка сессии",
    "login": "Вход",
    "logout": "Выход",
    "orders": "Список заказов",
    "checkout": "Покупка",
    "export": "Экспорт CSV",
    "other": "Другие действия",
    "rejected": "Отказы приложения · 4xx",
    "edge": "4xx без ответа приложения",
    "failed": "Ошибки · 5xx",
    "pace": "Темп",
    "latency": "Задержка · p90",
}
GENERIC = {
    **LABEL,
    "home": "Главная",
    "catalog": "Чтение",
    "orders": "Список",
    "checkout": "Изменение данных",
    "export": "Выгрузка",
}
PHASE = {
    "learning": ("gap", "Идёт обучение"),
    "ready": ("ok", "Эталон собран"),
    "normal": ("ok", "Привычный поток"),
    "watch": ("gap", "Наблюдаем отклонение"),
    "alert": ("bad", "Устойчивое отклонение"),
    "excluded": ("gap", "Группа исключена"),
    "outlier": ("gap", "Нетипичная группа"),
    "recovering": ("gap", "Проверяем восстановление"),
    "recovered": ("ok", "Поток восстановился"),
}
DELIVERY = {
    "live": ("ok", "WAF на связи"),
    "waiting": ("gap", "Ждём сигнал WAF"),
    "stale": ("bad", "Потеряна связь с WAF"),
    "degraded": ("bad", "Проверьте источник данных"),
}
STYLES = """
.line,.meter-label {display:flex;align-items:baseline;justify-content:space-between;
  flex-wrap:wrap;gap:.45rem 1rem}
.line {font-size:.88rem;color:var(--sub)}
.line a {display:inline-block;padding:.45rem 0}
.line span:first-child {font-weight:600}
.signal {margin:1rem 0 .4rem;font-size:1.28rem;font-weight:650;letter-spacing:-.02em}
.readouts {display:grid;grid-template-columns:repeat(3,1fr);margin:1rem 0;
  border-block:1px solid var(--rule);padding:.9rem 0;gap:1rem}
.readouts>div {display:flex;flex-direction:column;justify-content:space-between;min-width:0}
.readouts dt {font-size:.86rem;color:var(--sub)}
.readouts dd {margin:0;font:700 2rem/1.2 Georgia,serif}
.meter {display:flex;background:var(--paper);height:.65rem;overflow:hidden;border-radius:.25rem;
  margin:.6rem 0 .45rem;border:1px solid var(--rule)}
.meter div {height:100%;background:var(--green)}
.meter .pending {background:var(--amber);opacity:.7}
.history {display:flex;gap:.2rem;margin:.9rem 0 .65rem}
.history span {flex:auto;height:.6rem;background:currentColor;border-radius:.1rem}
.num {text-align:right}
.alert {border-inline-start:.25rem solid var(--red)}
.note {margin:.3rem 0;color:var(--sub);font-size:.9rem}
.chart {display:flex;align-items:end;gap:.45rem;height:4.5rem;margin:.75rem 0 .25rem;
  background:linear-gradient(transparent 49%,var(--paper) 50%,transparent 51%)}
.chart i {flex:1;background:var(--green);min-height:2px;border-radius:.2rem .2rem 0 0}
.chart i.empty {background:var(--rule)}
.axis {display:flex;justify-content:space-between;font-size:.8rem;color:var(--sub)}
.recent {margin:.8rem 0 0}
.recent p {margin:.25rem 0}
@media (max-width:35rem) {
  .line {gap:0 .7rem}.readouts {gap:.6rem}.readouts dt {font-size:.8rem}
  .readouts dd {font-size:1.65rem}.signal {font-size:1.15rem}
}
@media print {.controls {display:none}}
"""


def timing_message(signal: Timing | None) -> str:
    """Older local readings have just the timing_only flag."""
    return {
        "pace": "Вырос темп запросов.",
        "latency": "Выросло время обработки у шлюза (p90).",
        "both": "Выросли темп запросов и время обработки у шлюза (p90).",
        None: "В последней группе отклонился только темп или задержка.",
    }[signal]


def stamp(ts: int | None, *, date: bool = False) -> str:
    if ts is None:
        return "—"
    return datetime.fromtimestamp(ts, UTC).strftime("%d.%m.%Y %H:%M:%S" if date else "%H:%M:%S")


def fmt(key: str, value: float) -> str:
    if key == "pace":
        return f"{value:.2f} зап/с".replace(".", ",")
    if key == "latency":
        return f"{value:.1f} мс".replace(".", ",")
    return f"{value / SIZE:.1%}".replace(".0%", "%").replace(".", ",")


def reason(item: Change, labels=LABEL) -> str:
    key = item.metric
    if item.support:
        sample = item.support
        return (
            f"{labels[key]} · <b>{fmt(key, sample.average)}</b> в среднем "
            f"за {len(sample.recent)} групп. Раньше {fmt(key, item.expected)} "
            f"(групп в эталоне {sample.groups}), граница {fmt(key, item.limit)}. "
            f"В последней группе {fmt(key, item.observed)}."
        )
    reference = "первичный эталон" if item.against == "initial" else "профиль"
    return (
        f"{labels[key]} · <b>{fmt(key, item.observed)}</b>"
        f" ({reference} {fmt(key, item.expected)}, граница {fmt(key, item.limit)})"
    )


def evidence(row: Window, *, title: str, labels=LABEL) -> str:
    lines = ""
    for c in row.changes:
        progress = (
            f" · групп подряд {c.consecutive} из {c.required}" if row.phase == "watch" else ""
        )
        lines += f"<p>{reason(c, labels)}{progress}</p>"
    return (
        f'<aside class="alert"><p><b>{title}</b> · группа {row.index} · '
        f"{stamp(row.at, date=True)} UTC</p>{lines}"
        "<p class='note'>Сравните со временем релиза или акции. Изменение само по себе "
        "не доказывает атаку.</p></aside>"
    )


def status(s: Snapshot) -> tuple[str, str, str]:
    state = s.state
    row = state.last
    if not s.storage_ok:
        return "bad", "Профиль не сохранён", "Проверьте доступность локального тома."
    if s.delivery != "live":
        color, title = DELIVERY[s.delivery]
        return (
            color,
            title,
            "Свежих достоверных данных пока нет. Ниже показана сохранённая история.",
        )
    if s.last_request is None or s.at - s.last_request > IDLE:
        return (
            "gap",
            "Ожидаем запросы",
            ("Откройте витрину MyShop. Служебные проверки доступности в обучение не входят."),
        )
    if state.open_alert and row and s.recovery_remaining == 2:
        if s.timing_only:
            return (
                "bad",
                "Тревога остаётся открытой",
                timing_message(s.timing_signal) + " Ждём две обычные группы подряд.",
            )
        return (
            "bad",
            "Устойчивое отклонение",
            "Обучение приостановлено до двух обычных групп подряд.",
        )
    if s.hold:
        title = {
            "failed": "Есть ошибка сервера",
            "edge": "Получен 4xx без ответа приложения",
            "rejected": "Частые отказы приложения",
        }[s.hold]
        return "gap", title, "Текущая группа исключена из обучения. Сравнение продолжится."
    if not row or s.interrupted:
        return "gap", "Собираем данные", f"Для оценки этой группы нужно {SIZE} запросов."
    text = {
        "learning": "Сравнение начнётся после сбора исходного профиля.",
        "ready": "Со следующей группы сравниваем поток с накопленной историей.",
        "normal": "Последняя группа укладывается в профиль. Обучение продолжается.",
        "watch": "Ждём повтора по тому же признаку. Эта группа не повлияет на профиль.",
        "excluded": "Ошибки или частые отказы. Эта группа не повлияет на профиль.",
        "outlier": "Эта группа отличается от остальных. Ждём дополнительные наблюдения.",
        "recovering": "Одна обычная группа после отклонения. Нужна ещё одна.",
        "recovered": "Две обычные группы подряд. Обучение продолжится со следующей.",
        "alert": "Проверьте изменения потока.",
    }
    return *PHASE[row.phase], text[row.phase]


def history(rows: list[Window], labels=LABEL) -> str:
    bars, entries = "", ""
    for row in rows:
        color, label = PHASE[row.phase]
        bars += f'<span class="{color}" title="№ {row.index} · {label}"></span>'
        detail = ", ".join(labels[c.metric] for c in row.changes)
        desc = f"<br><small>{detail}</small>" if detail else ""
        entries = (
            f"<tr><td>№ {row.index}<br><small>{stamp(row.at)} UTC</small></td>"
            f'<td class="{color}">{label}{desc}</td>'
            f'<td class="num">{"Да" if row.learned else "Нет"}</td></tr>'
        ) + entries
    return (
        f'<h2>Последние группы</h2><div class="history" aria-hidden="true">{bars}</div>'
        "<table><thead><tr><th>Группа</th><th>Оценка</th><th class='num'>Принята</th></tr>"
        f"</thead><tbody>{entries}</tbody></table>"
    )


def live_minute(s: Snapshot, labels=LABEL) -> str:
    r = s.recent
    peak = max(r.buckets)
    if not peak:
        return '<h2>Последняя минута</h2><p class="note">За минуту запросов не было.</p>'
    bars = "".join(
        f'<i class="{"" if n else "empty"}" style="height:{100 * n / peak:.2f}%" title="{n}"></i>'
        for n in r.buckets
    )
    actions = " · ".join(
        f"{labels[key]} {n}" for key, n in sorted(r.actions.items(), key=lambda pair: -pair[1])
    )
    values = ", ".join(str(n) for n in r.buckets)
    errors = "bad" if r.failed else ""
    return (
        "<h2>Последняя минута</h2>"
        f'<div role="img" class="chart" aria-label="Запросов за каждые 5 секунд — {values}">'
        f'{bars}</div><div class="axis"><span>−60 с</span>'
        f"<span>Пик {peak} за 5 с</span><span>Сейчас</span></div>"
        f'<div class="recent"><p>{actions}</p><p class="note">Отказы приложения {r.rejected} · '
        f'4xx без ответа приложения {r.edge} · <span class="{errors}">Ошибки 5xx '
        f"{r.failed}</span></p></div>"
    )


REASONS = {
    "sale": "Акция",
    "release": "Изменение после релиза",
    "exercise": "Плановая проверка",
    "incident": "Подтверждённый инцидент",
    "unresolved": "Нужен разбор",
}


def rhythm_note(rhythm: dict | None) -> str:
    if not rhythm:
        return ""
    start = rhythm["hour"]
    return (
        f"<aside><b>В это время · {start:02}–{start + 2:02} ч UTC</b>"
        f"<p>Похожий состав действий · {rhythm['similar']} из "
        f"{rhythm['days']} дней с достаточными данными.</p>"
        '<p class="note">Сравнение с предыдущими двумя неделями. '
        "Учитываем группы без ошибок и отказов. Повторяемость не снимает тревогу.</p></aside>"
    )


def feedback(s: Snapshot) -> str:
    state = s.state
    if not state.reviews:
        return ""
    body = "<h2>Разбор отклонений</h2>"
    if state.last and (match := state.neighbor(state.last, s.at)):
        body += (
            f"<aside><b>Похоже на группу № {match.index}</b>"
            f"<p>Тогда владелец выбрал «{REASONS[match.reason]}». "
            "Проверьте причину нового события отдельно.</p></aside>"
        )
    body += "<ul>"
    for review in reversed(state.reviews):
        body += f"<li>№ {review.index} · {REASONS[review.reason]}</li>"
    return body + (
        '</ul><p class="note">Оценки помогают узнать похожую группу в течение 30 дней. '
        "Права, эталон и состояние тревоги остаются прежними.</p>"
    )


def guard_note(s: Snapshot) -> str:
    if s.state.scope.startswith("app."):
        return ""
    modes = {True: "включена", False: "выключена", None: "нет свежих данных"}
    rows = (
        ("Экспорт CSV", s.recent.paused_exports, s.paused_exports),
        ("Список заказов", s.recent.paused_order_reads, s.paused_order_reads),
        ("Повтор заявки", s.recent.paused_checkouts, s.paused_checkouts),
    )
    strict = s.mode == "strict" and s.rules
    rule = (
        "Для выгрузки действует порог в два отказа, для заказов — в три."
        if strict
        else "Порог паузы — три отказа."
    )
    table = "".join(
        f'<tr><th scope="row">{label}</th><td class="num">{minute}</td>'
        f'<td class="num">{total}</td></tr>'
        for label, minute, total in rows
    )
    return (
        f"<aside><b>Автопауза экспорта CSV · {modes[s.guard]}</b>"
        f"<p>Автопауза заказов · {modes[s.orders_guard]}</p>"
        "<table><thead><tr><th>Остановлено</th><th class='num'>За минуту</th>"
        f"<th class='num'>Всего</th></tr></thead><tbody>{table}</tbody></table>"
        f"<p class='note'>{rule} Период подсчёта 30 с, пауза 15 с. "
        "Список защищён от повторов со старой сессией. Для оформления пауза "
        "касается только точной копии отклонённой заявки. Исправления проходят сразу.</p>"
        "</aside>"
    )


def dashboard(
    s: Snapshot,
    *,
    live: bool = False,
    paused: bool = False,
    project: str = "MyShop",
    build: str = "C",
    generic: bool = False,
) -> str:
    state = s.state
    row = state.last
    custom = state.scope.startswith("app.")
    labels = GENERIC if generic or custom else LABEL
    ingress = (
        "Onion"
        if state.scope == ONION_SCOPE or state.scope.startswith(("app.onion.", "edge.onion."))
        else "Веб"
    )
    source = "источника" if custom else "WAF"
    link = ""
    if live:
        link = (
            '<a href="/">Продолжить обновление</a>'
            if paused
            else '<a href="/?pause=1">Приостановить</a>'
        )
        link = f'<span class="controls">{link} · <a href="/snapshot.json">JSON</a></span>'
    color, heading, detail = status(s)
    cls, delivery = DELIVERY[s.delivery]
    if custom:
        delivery = delivery.replace("WAF", "Источник")
        heading = heading.replace("WAF", "Источник")
        detail = detail.replace("Откройте витрину MyShop. ", "")
    if state.scope.startswith("edge."):
        detail = detail.replace("Откройте витрину MyShop. ", "Откройте приложение через прокси. ")
    phrase = "Пауза" if paused else "Обновление каждые 3 с" if live else "Локальный снимок"
    body = f"""<div class="line"><span class="{cls}">{delivery}</span>{link}</div>
<h1>Трафик {escape(project)}</h1>
<p class="meta">{ingress} · {phrase} · {stamp(s.at, date=True)}&nbsp;UTC</p>
<p class="signal {color}">{heading}</p><p>{detail}</p>
<dl class="readouts">
<div><dt>Запросов</dt><dd>{s.total}</dd></div>
<div><dt>За минуту</dt><dd>{s.minute}</dd></div>
<div><dt>Отклонений</dt><dd>{state.alerts}</dd></div>
</dl>"""
    if s.mode:
        name = {
            "observe": "Только наблюдение",
            "learn": "Обучение",
            "protect": "Защита",
            "strict": "Строгая защита",
        }[s.mode]
        if s.delivery != "live":
            name = "Последний известный режим · " + name
        body += f"<p><b>{name}</b> · согласовано дополнительных правил {s.rules}</p>"
    if s.mode == "observe":
        body += "<p>Запросы учитываются. Обновление эталона и временные паузы выключены.</p>"
    elif state.initial:
        body += (
            f'<div class="meter-label"><b>Текущая группа</b>'
            f"<span>{s.partial} из {SIZE}</span></div>"
            f'<div class="meter"><div style="width:{100 * s.partial // SIZE}%"></div></div>'
            f'<p class="note">Групп в профиле {state.learned} · '
            f"Вне обучения {state.excluded} · Откатов {state.resets}</p>"
        )
    else:
        accepted = 100 * state.learned / WARMUP
        pending = 0 if s.hold else 100 * s.partial / (SIZE * WARMUP)
        body += (
            f'<div class="meter-label"><b>Первичное обучение</b>'
            f"<span>Групп {state.learned} из {WARMUP}</span></div>"
            f'<div class="meter"><div style="width:{accepted}%"></div>'
            f'<div class="pending" style="width:{pending}%"></div></div>'
            f'<p class="note">В текущей группе {s.partial} из {SIZE} запросов. '
            f"Для профиля нужно минимум {SIZE * WARMUP}. "
            f"Осталось принять групп — {s.warmup_remaining}. Исключено групп {state.excluded}.</p>"
        )
    if row and row.phase == "watch":
        body += evidence(row, title="Проверяем сдвиг", labels=labels)
    if state.last_alert:
        title = "Открытое отклонение" if state.open_alert else "Последнее отклонение"
        body += evidence(state.last_alert, title=title, labels=labels)
    body += rhythm_note(state.rhythm())
    body += feedback(s)
    if not generic:
        body += guard_note(s)
    elif s.mode:
        body += (
            f"<p>Пауз на входе {s.paused_total}. "
            "Сверьте решения по операциям в panicless insights.</p>"
        )
    body += live_minute(s, labels)
    if row:
        body += (
            "<h2>Последняя группа</h2>"
            f'<p class="note">№ {row.index} · {stamp(row.at, date=True)} UTC · {SIZE} запросов. '
            "Справа профиль с учётом принятых групп.</p>"
            "<table><thead><tr><th>Показатель</th><th class='num'>Группа</th>"
            "<th class='num'>Профиль</th></tr></thead><tbody>"
        )
        for key in METRICS:
            value = fmt(key, row.values.values[key])
            expected = fmt(key, state.active.mean.values[key]) if state.initial else "—"
            emphasis = "gap" if any(c.metric == key for c in row.changes) else ""
            body += (
                f'<tr><th scope="row">{labels[key]}</th><td class="num {emphasis}">{value}</td>'
                f'<td class="num">{expected}</td></tr>'
            )
        body += "</tbody></table>" + history(state.history, labels)
    body += (
        "<aside><p><b>Как работает анализ</b></p><p>Модель сравнивает действия, долю отказов, "
        "темп запросов и время ответа. Для резких изменений нужны две или три "
        "группы подряд. Небольшие сдвиги в составе действий проверяем за 12 и 80 групп "
        "по более ранней истории. Сама тревога никого не блокирует.</p></aside>"
        f"<footer>{ingress} · сборка {escape(build)} · сигнал {source} "
        f"{stamp(s.last_signal)} UTC · "
        f"перерывов наблюдения {state.gaps} · исключено при обработке {state.discarded} · "
        f"неверных сообщений {state.invalid}. "
        "Считаем полученные события. Число пропущенных при перезапуске неизвестно.</footer>"
    )
    return page(f"Трафик {project} · Panicless", f"{project} · Наблюдение", body, styles=STYLES)
