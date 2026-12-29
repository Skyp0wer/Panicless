"""Script-free installation view. Only typed readings and escaped evidence reach HTML."""

from html import escape

from ..dashboard import ROLE, STYLES, focus, form, hidden, render_item
from ..page import page
from ..stream.report import stamp, timing_message
from .discovery import REASONS
from .rollout import decision
from .watch import MESSAGES

MODES = {
    "observe": "Наблюдение",
    "learn": "Обучение",
    "protect": "Защита",
    "strict": "Строгий",
}
IMPACT = {
    "observe": "Профиль перестанет обучаться. Автопаузы отключатся. WAF сохранит свои правила.",
    "learn": "Начнётся обучение. Автопаузы отключатся. WAF сохранит свои правила.",
    "protect": "Три подтверждённых отказа за 30 с дадут паузу на 15 с в этой сессии.",
    "strict": "Два подтверждённых отказа за 30 с дадут паузу на 15 с в этой сессии.",
}
LEARNING = {
    "warming": "Собирается эталон",
    "off": "Обучение выключено",
    "ready": "Эталон готов",
    "unknown": "Нет оценки",
}
STYLE = (
    STYLES
    + """
.desk{border-bottom:1px solid var(--rule);padding-bottom:.65rem}
.desk form{margin:0}.desk small{font-weight:500}
.desk button{padding:.35rem .85rem}
.hero{margin:1.55rem 0 1.15rem}
.hero h1{margin-top:.15rem}.hero p{margin-bottom:.4rem}
.hero .stamp{margin-bottom:.4rem}
.lanes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,25rem),1fr));
  gap:1.75rem;margin:.75rem 0 1rem}
.lane{min-width:0;padding:1.15rem 0;border-top:2px solid var(--ink)}
.lane h2{margin:0;color:var(--ink);font:700 1.6rem/1.3 Georgia,serif}
.lane details:last-child{padding-bottom:.05rem}.lane .ledger{margin-bottom:.7rem}
.lane .ledger li{align-items:center;padding:.5rem 0}
.lane .ledger b{font-size:.9rem}
.lane .readouts{margin:.65rem 0 .4rem;gap:.45rem}
.lane .readouts dd{font-size:1.72rem}
.lane .readouts dt{font-size:.82rem}
.lane .readouts>div{justify-content:start}
.lane .readouts>div>dt{flex:1}
.lane .note{font-size:.93rem;margin:.6rem 0}
.lane nav{margin:.4rem 0 .7rem;align-items:center}
.lane a,.desk a,nav a{display:inline-flex;align-items:center;min-height:2.75rem;
 box-sizing:border-box;font-size:.95rem}
.lane select{font-size:1rem}
.desk small{font-size:.87rem}
.attention{margin:1rem 0;border-inline-start:4px solid var(--amber);padding-left:.95rem}
.highlight{margin:1rem 0 1.3rem}
.highlight .decision{margin:.4rem 0}
.highlight .decision a{display:inline-block;padding:.55rem 0}
.plan{padding:1rem 1.2rem;background:var(--paper);margin:1rem 0;scroll-margin-top:1rem}
.plan h2{margin:.25rem 0 .6rem}
.plan .ledger strong{font:600 .9rem ui-monospace,monospace}
.plan form+form{margin-top:.5rem}
.history{padding:0;list-style:none}
.history li{padding:.55rem 0;border-bottom:1px solid var(--rule)}
.history small{display:block}
.quick{border-block:1px solid var(--rule);align-items:center;margin-bottom:1.2rem}
.quick form{margin:.35rem 0 .35rem auto}
.quick a{margin-right:.35rem}
section:target,.plan:target{border-top-color:var(--amber)}
@media(max-width:35rem){
 .hero{margin:1rem 0 .75rem}.quick{gap:0 .9rem}.quick form{width:100%;margin:0 0 .7rem}
 .quick button,.lane .settings button{width:100%}.desk{align-items:center}
 .lanes{gap:.65rem}.lane{padding:.9rem 0}.lane .settings{padding-inline:.75rem}
 .lane .readouts dd{font-size:1.4rem}.lane .readouts dt{font-size:.78rem}
 .lane .ledger{font-size:.92rem}.lane .ledger li{gap:.25rem .4rem}
 .lane .ledger b{font-size:.85rem}.plan{padding:.7rem .75rem}
 .desk small{font-size:.8rem} .desk button{font-size:.86rem}
}
"""
)


def label(yes, good, bad):
    if yes is None:
        return '<b class="gap">Нет данных</b>'
    return f'<b class="ok">{good}</b>' if yes else f'<b class="bad">{bad}</b>'


def stats(item, demo):
    if not item or not item.events:
        return '<p class="gap">Нет свежего снимка потока. Данные об обучении недоступны.</p>'
    names = (
        ("Экспорт CSV", "Список заказов", "Оформление")
        if demo
        else ("Выгрузка", "Список", "Запись")
    )
    details = " · ".join(
        f"{name} {count}"
        for name, count in zip(
            names,
            (item.paused_exports, item.paused_order_reads, item.paused_checkouts),
            strict=True,
        )
    )
    alerts = ""
    progress = ""
    if p := item.progress:
        progress = (
            f" · в текущей группе {p.partial} · вне групп {p.discarded}"
            f" · исключено полных групп {p.excluded}"
        )
        if p.warmup_remaining:
            progress += f" · до эталона нужно групп {p.warmup_remaining}"
        if p.timing_only:
            alerts += f'<p class="meta">{timing_message(p.timing_signal)}</p>'
        if p.recovery_remaining:
            alerts += (
                f'<p class="meta">До закрытия тревоги нужно спокойных групп подряд — '
                f"{p.recovery_remaining}.</p>"
            )
    if item.open_alert:
        alerts += '<p class="gap">Есть отклонение трафика. Сверьте его с изменениями в сервисе.</p>'
    if item.conflicts:
        alerts += (
            f'<p class="bad">Расхождений с ожидаемыми правами в профиле — {item.conflicts}.</p>'
        )
    return f"""{alerts}
<dl class="readouts" aria-label="Счётчики входа">
<div><dt>Запросы</dt><dd>{item.requests}</dd></div>
<div><dt>Автопаузы</dt><dd>{item.pauses}</dd></div>
<div><dt>Тревоги</dt><dd>{item.alerts}</dd></div>
</dl><p class="meta">С начала профиля · групп {item.groups}{progress}</p>
<details><summary>Что ограничено</summary>
<p>Ответы 429 во время паузы</p><p>{details}</p>
<p>За последнюю минуту поступило запросов — {item.minute}. Отказы приложения — {item.rejected}.
Ответы 4xx до приложения — {item.edge}. Ошибки 5xx — {item.failed}.</p>
<p class="meta">Перерывы наблюдения — {item.gaps}. Некорректные записи — {item.invalid}.
Учтены полученные события. При перезапуске часть событий может потеряться.
Сама по себе аномалия не ограничивает доступ.</p></details>"""


def lane(ingress, item, policy, *, enabled, demo, owner, csrf, sid):
    mode = MODES[policy.mode] if policy else "Режим неизвестен"
    note = (
        '<p class="meta">Проверен локальный вход · Tor отдельно</p>'
        if ingress == "onion" and item and item.healthy
        else '<p class="meta">Локальный вход · Tor отдельно</p>'
        if ingress == "onion"
        else '<p class="meta">Локальный HTTP через прокси</p>'
    )
    tests = (
        ("Приложение", "application", "Отвечает", "Нет ответа"),
        ("Правило WAF", "control", "Запрет проверен", "Нет подтверждения"),
        ("События", "events", "Поступают", "Нет потока"),
        ("Хранилище", "storage", "Доступно", "Нет записи"),
    )
    facts = "".join(
        f"<li><span>{name}</span>{label(getattr(item, key, None), good, bad)}</li>"
        for name, key, good, bad in tests
    )
    footer = ""
    if enabled and item and item.events:
        footer += (
            f'<nav><a href="/console/flow/{ingress}">Трафик и отклонения · '
            f"{ingress.capitalize()}</a></nav>"
        )
    if enabled and owner:
        options = "".join(
            f'<option value="{key}"{" selected" if policy and key == policy.mode else ""}>'
            f"{title}</option>"
            for key, title in MODES.items()
        )
        check = form(
            "preview",
            csrf,
            sid,
            hidden("ingress", ingress) + f'<label class="form-line">Режим · {ingress.capitalize()}'
            f'<select name="target">{options}</select></label>'
            '<button class="alt">Сравнить режимы</button>',
        )
        footer += (
            '<details class="settings"><summary>Настроить защиту</summary>'
            f"<p>Сначала проверьте влияние на покупателей. Потребуется подтверждение.</p>{check}"
            "</details>"
        )
    learning = LEARNING[item.learning] if item and item.events else LEARNING["unknown"]
    active = ""
    if item and item.events and policy:
        if policy.mode in ("observe", "learn"):
            active = "Автопаузы выключены"
        elif demo:
            active = "Паузы для выгрузок, чтения заказов и оформления"
        else:
            active = f"Операций с автопаузой — {item.rules}"
    return f"""<article class="lane" id="lane-{ingress}">
<div class="line"><h2>{ingress.capitalize()}</h2><span class="pill">{mode}</span></div>
{note}<ul class="ledger">{facts}</ul>
<p class="meta">{learning}{" · " + active if active else ""}</p>
{stats(item, demo)}{footer}</article>"""


def plan(proposal, csrf, sid, demo):
    if not proposal:
        return ""
    info = proposal.analysis
    target = proposal.target
    intro = IMPACT[target]
    if demo and target in ("protect", "strict"):
        intro += " Для заказов остаются отдельные условия MyShop."
    if demo and target in ("observe", "learn"):
        intro = intro.replace(
            "Автопаузы отключатся.", "Паузы для выгрузок, чтения заказов и оформления отключатся."
        )
    changes = ""
    if info:
        rows = ""
        for index, row in enumerate(info["operations"], 1):
            if row["reason"] == "not_applicable":
                continue
            tag = "Предложено" if index in info["approved"] else REASONS[row["reason"]]
            rows += (
                f"<li><strong>{escape(row['operation'])}</strong><b>{tag}</b>"
                f"<small>Разрешено {row['allowed']} · отказов {row['denied']} · "
                f"было бы пауз {row['would_pause']} · риск лишних отказов {row['unsafe']}"
                f" · расхождений {row['conflicts']}</small></li>"
            )
        if rows:
            changes += '<ul class="ledger">' + rows + "</ul>"
        if not info["review"]:
            changes += '<p class="gap">Пока нет подходящих операций. Режим не изменён.</p>'
    confirm = ""
    for choice, title in (("confirm", "Подтвердить изменение"), ("cancel", "Отменить")):
        if choice == "confirm" and info and not info["review"]:
            continue
        css = ' class="alt"' if choice == "cancel" else ""
        confirm += form(
            choice, csrf, sid, hidden("token", proposal.token) + f"<button{css}>{title}</button>"
        )
    return f"""<div class="plan" id="operation"><span class="meta">Предпросмотр ·
{proposal.ingress.capitalize()}</span>
<h2>{MODES[proposal.previous]} → {MODES[target]}</h2><p>{intro}</p>{changes}
<p class="meta">Новый режим начнёт отсчёт пауз заново. Предложение действует две минуты.
Новая выборка или переключение выпуска могут потребовать ещё одного сравнения.</p>
{confirm}</div>"""


def journal(book, now):
    if not book.at:
        return (
            '<p class="meta">Запустите <code>panicless watch</code> для регулярных проверок '
            "и уведомлений о сбоях.</p>"
        )
    since = f'<p class="meta">Последний проход {stamp(book.at, date=True)} UTC</p>'
    if not book.at <= now <= book.next_by:
        since += '<p class="gap">Метка устарела. Проверьте, работает ли watch.</p>'
    active = "".join(
        f'<li class="gap"><b>{name.capitalize()}</b> · {MESSAGES[code]}</li>'
        for name, flags in book.active.items()
        for code in flags
    )
    timeline = "".join(
        f"<li><small>{stamp(row.at, date=True)} UTC · {row.component.capitalize()}</small>"
        f"{'Проблема' if row.state == 'open' else 'Снято'} · {MESSAGES[row.flag]}</li>"
        for row in reversed(book.history[-20:])
    )
    return (
        since
        + (f'<ul class="history">{active}</ul>' if active else "")
        + (
            f'<details><summary>Последние изменения</summary><ul class="history">{timeline}</ul>'
            "</details>"
            if timeline
            else ""
        )
    )


def render(
    *,
    now,
    config,
    grant,
    sid,
    csrf,
    selected,
    running,
    entry,
    book,
    pulse,
    compatible,
    proposal,
    notice,
):
    valid = bool(
        running
        and pulse
        and pulse.fresh(now)
        and not (book.at >= pulse.at and "unavailable" in book.active.get("service", []))
    )
    readings = {item.ingress: item for item in pulse.items} if valid else {}
    clear, message = False, ""
    if not running:
        message = "Нет активной установки с этими настройками. Выполните panicless up."
    elif not valid:
        message = "Нужна свежая проверка входов."
    elif any(not row.healthy for row in readings.values()):
        message = "Проверьте доступность компонентов."
    elif any(row.conflicts or row.open_alert for row in readings.values()):
        message = "Есть отклонения в потоке."
    elif not compatible:
        message = "Версия приложения и история не совпадают."
    elif not entry:
        message = "Входы отвечают. Проверок выпуска пока нет."
    elif decision(entry["report"]):
        message = (
            "Есть нарушение в выпуске."
            if decision(entry["report"]) == 1
            else "Не хватает подтверждений выпуска."
        )
    elif any(book.active.values()):
        message = "В журнале остались открытые проблемы."
    else:
        clear, message = True, "Локальная проверка пройдена."
    tone = "ok" if clear else ("bad" if entry and decision(entry["report"]) == 1 else "gap")
    current = selected.cycle if selected else None
    name = (
        f"{escape(current.build)} · {escape(current.deployment)}"
        if current
        else "До первого выпуска"
    )
    lead = focus(entry, interactive=True) if entry and compatible else ""
    if entry:
        history = render_item(entry, csrf, now, highlighted=bool(lead))
        review = "".join(
            f'<a href="/console/advice/{key}">Разбор · {key.capitalize()}</a>'
            for key in sorted(entry["report"]["transport"])
        )
    else:
        command = (
            "panicless deploy --sequence 1 --deployment release-1 --build C1"
            if config.application.example
            else "panicless deploy --project-file project.json --release finished"
        )
        review = ""
        history = (
            f'<section id="scope-{sid}"><h2>Проверки выпуска</h2>'
            "<p>Для проверки прав нужны результаты тестов обеих ролей.</p>"
            f"<code>{command}</code></section>"
        )
    action = ""
    if running and grant.role != "viewer":
        action = form("measure", csrf, sid, "<button>Проверить входы</button>")
    last = (
        "Последняя проверка " + stamp(pulse.at, date=True) + " UTC"
        if pulse
        else "Нет проверки для этих настроек"
    )
    items = "".join(
        lane(
            k,
            readings.get(k),
            selected.policy(k) if selected else None,
            enabled=running,
            demo=bool(config.application.example),
            owner=grant.role == "owner",
            csrf=csrf,
            sid=sid,
        )
        for k in sorted(config.listeners, reverse=True)
    )
    logout = form("logout", csrf, 0, '<button class="alt">Выйти</button>')
    banner = f'<p role="status" class="attention">{escape(notice)}</p>' if notice else ""
    change = plan(proposal, csrf, sid, bool(config.application.example))
    body = f"""
<div id="overview" class="desk line">
<small>{ROLE[grant.role]} · {escape(config.environment)}</small>
{logout}</div>
{banner}{change}
<div class="hero"><span class="stamp {tone}">{message}</span>
<h1>{escape(config.project)}</h1><p>{name}</p><div class="highlight">{lead}</div>
<small>{last}</small></div>
<nav class="quick" aria-label="Разделы"><a href="#scope-{sid}">Выпуски</a>
<a href="#journal">Журнал</a><a href="/console/">Обновить</a>{action}</nav>
<h2>Последняя проверка входов</h2>
<div class="lanes">{items}</div>
<h2 id="journal">Наблюдение и уведомления</h2>{journal(book, now)}
<h2>Тесты при выпуске</h2>
{f"<nav>{review}</nav>" if review else ""}{history}
<footer>Страница показывает последний снимок. «Обновить» читает его без запроса в приложение.
Контрольное правило WAF проверяется отдельно от прав пользователей.
Разбор формируется локально без отправки данных модели.</footer>"""
    return page(config.project + " · Panicless", "Состояние защиты", body, forms=True, styles=STYLE)
