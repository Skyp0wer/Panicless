"""Server-rendered workspace. The same document remains useful offline, without scripts."""

import json
import time
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from .controls import coverage, findings, gate, transport_gap
from .decisions import LABELS, REASONS, reviews
from .observe import summary as stream_summary
from .output import publish_pair
from .page import page
from .report import attention, render_checks, render_controls, waf_evidence
from .stream.report import PHASE, rhythm_note
from .stream.report import STYLES as STREAM_STYLES
from .updates import installation, load
from .workspace import Grant, database, has_table, lookup, recent

STYLES = (
    STREAM_STYLES
    + """
main,header div{width:min(68rem,91%)}
main{padding-top:1.35rem}
section{padding:1.5rem 0 1.8rem;border-top:2px solid var(--ink);scroll-margin-top:1rem}
h1{font-size:clamp(2rem,4.8vw,3rem)}
section h2{margin:.25rem 0 .45rem}
.scope-name{font:bold 1.8rem/1.2 Georgia,serif;letter-spacing:-.03em}
.eyebrow{font-size:.84rem;letter-spacing:.04em}
summary{overflow-wrap:anywhere}
summary::marker{color:var(--sub)}
nav{display:flex;flex-wrap:wrap;gap:.35rem 1rem;margin:0 0 1.3rem}
nav a,.line a{padding:.35rem 0}
.columns{display:grid;grid-template-columns: minmax(0,1.3fr) minmax(0,1fr);gap:2.25rem}
.stamp{display:flex;align-items:center;gap:.4rem;font-size:.94rem;font-weight:650}
.stamp::before{content:"";width:.55rem;height:.55rem;background:currentColor;border-radius:100%}
.rail{display:flex;align-items:end;gap:4px;height:4.25rem;margin:1.25rem 0 .5rem}
.rail span{flex:1;min-width:0;border-top:.33rem solid currentColor}
.rail i{display:block;width:100%;height:100%;background:currentColor;opacity:.19}
.ledger{padding:0;list-style:none;margin:.5rem 0 1rem}
.ledger li{display:flex;align-items:baseline;gap:.4rem .8rem;flex-wrap:wrap;
  padding:.55rem 0;border-bottom:1px solid var(--rule)}
.ledger li> :first-child{margin-right:auto}
.ledger li small{font-size:.83rem}
.ledger a{font-weight:600}
.ledger .route-note{display:grid;text-align:right}
.count{white-space:nowrap}
.pill{display:inline-block;font-size:.83rem;background:var(--paper);color:var(--sub);
  border-radius:4px;padding:.2rem .55rem}
form{display:flex;flex-wrap:wrap;gap:.8rem;align-items:end;margin:.6rem 0}
input,select,button{box-sizing:border-box;font:inherit;color:var(--ink);background:var(--bg);
 border:1px solid var(--rule);min-height:2.75rem;border-radius:.4rem;padding:.45rem .7rem;
 max-width:100%}
select,input{display:block;width:100%;margin-top:.25rem}
label{max-width:100%;display:block;font-size:.92rem}
button{color:var(--bg);background:var(--ink);cursor:pointer;border-color:transparent;
 font-weight:600;font-size:.92rem}
button.alt{color:var(--ink);background:var(--paper);border-color:var(--rule)}
:is(button,input,select):focus-visible{outline:3px solid var(--amber);outline-offset:3px}
.form-line{flex:1 1 11rem;min-width:0}
.ticket{width:8rem}
.decision{border-inline-start:3px solid var(--amber);padding-left:1rem;margin:1rem 0}
.decision code{display:block;margin-bottom:.6rem}
.decision aside{margin-top:.4rem}
.settings{background:var(--paper);padding:0 .9rem;border-radius:.4rem;border:0}
.operation{max-width:27rem}
.operation label,.operation button{width:100%}
@media(max-width:50rem){.columns{display:block}.columns>div+div{margin-top:1.45rem}}
@media(max-width:30rem){.readouts dt{font-size:.76rem}.readouts dd{font-size:1.55rem}
 .readouts{gap:.4rem}section{padding:1rem 0}.scope-name{font-size:1.55rem}
 .decision{padding-left:.6rem}.form-line{flex-basis:100%}.ticket{flex:1;min-width:6.5rem}
 h2{font-size:1.13rem}form{gap:.55rem}select,input{font-size:1rem}}
@media print {form,nav,.settings{display:none}section{break-before:page}}
"""
)

STATUS = [("ok", "Пройдено"), ("bad", "Нарушение"), ("gap", "Мало данных")]
ROLE = {"viewer": "Чтение", "developer": "Разработчик", "owner": "Владелец"}
CHOICES = {
    "investigate": ("investigate", "check", None, "Взять в работу"),
    "patch-ready": ("patch-ready", "code", None, "Исправлено в коде"),
    "mapping": ("false-positive", "mapping", 30, "Ошибка привязки · 30 дней"),
    "policy": ("accepted-risk", "policy", 30, "Принять риск · 30 дней"),
}


def scope_data(db, grant: Grant):
    sid = lookup(db, grant)
    history = recent(db, sid, limit=12)
    if not history:
        raise ValueError("No current data")
    report = history[0]
    active = installation(db, sid) if has_table(db, "installations") else None
    policy = load(db, sid, active["active"]) if active else None
    pending = None
    if grant.role == "owner" and has_table(db, "proposals"):
        item = db.execute("SELECT summary FROM proposals WHERE scope=?", (sid,)).fetchone()
        pending = json.loads(item["summary"]) if item else None
    return {
        "id": sid,
        "role": grant.role,
        "report": report,
        "history": [
            {
                "deployment": h["deployment"],
                "build": h["build"],
                "sequence": h["sequence"],
                "revision": h["revision"],
                "status": coverage(h),
                "policy": h.get("controls", {}).get("version"),
                "passed": h["passed"],
                "expected": h["expected"],
            }
            for h in history
        ],
        "policy": policy.version if policy else None,
        "revert": bool(active and active["previous"]),
        "pending": pending,
        "decisions": reviews(db, sid),
        "status": coverage(report),
        "missing": findings(report)[1] or transport_gap(report),
    }


def _priority(item):
    return ({1: 0, 2: 1, 0: 2}[item["status"]], item["id"])


def snapshot(state: Path, grants: list[Grant] | None = None):
    with database(state) as db:
        if grants is None:
            grants = [
                Grant(role="viewer", **dict(r))
                for r in db.execute("SELECT project,environment FROM scopes ORDER BY id")
            ]
        if not grants:
            raise ValueError("No accessible projects")
        items = [scope_data(db, grant) for grant in grants]
        for item in items:
            report = item["report"]
            item["streams"] = {
                k: data
                for k in report["transport"]
                if (data := stream_summary(state, report, k)) is not None
            }
    return {"at": int(time.time()), "projects": sorted(items, key=_priority)}


def hidden(name, value):
    return f'<input type="hidden" name="{name}" value="{escape(str(value))}">'


def form(action, csrf, sid, body):
    return (
        f'<form method="post" action="/console/{action}">{hidden("csrf", csrf)}'
        f"{hidden('scope', sid)}{body}</form>"
    )


def timeline(item, interactive, linked=False):
    history = item["history"]
    bars = ""
    entries = ""
    for entry in reversed(history):
        tone, _ = STATUS[entry["status"]]
        height = 12 + int(entry["passed"] / entry["expected"] * 88)
        bars += f'<span class="{tone}" style="height:{height}%"><i></i></span>'
    for entry in history:
        tone, label = STATUS[entry["status"]]
        build = escape(entry["build"])
        version = f" · правила {escape(entry['policy'])}" if entry["policy"] else ""
        if interactive or linked:
            href = (
                f"/console/report/{item['id']}/{entry['sequence']}"
                if interactive
                else f"report-{item['id']}-{entry['sequence']}.html"
            )
            build = f'<a href="{href}">{build}</a>'
        entries += (
            f"<li><span>{build}<br><small>Ред. {entry['revision']}{version}</small></span>"
            f'<span class="{tone}">{label}</span>'
            f"""<small class="count">{entry["passed"]} из {entry["expected"]}</small></li>"""
        )
    chart = ""
    if len(history) > 1:
        chart = (
            f'<div class="rail" aria-hidden="true">{bars}</div>'
            '<p class="meta">Совпадения по ролям · новые выпуски справа</p>'
        )
    return f'<h3>Выпуски</h3>{chart}<ul class="ledger">{entries}</ul>'


def decisions(item, csrf, now):
    current = item["report"]
    notes = item["decisions"]
    rows = ""
    for episode in reversed(current["episodes"]):
        if episode["closed_in"]:
            continue
        key = episode["id"]
        rows += (
            f'<div class="decision"><b>№ {key} · {escape(episode["ingress"])}</b>'
            f"<code>{escape(episode['test_id'])}</code>"
        )
        note = next((r for r in notes if r["episode"] == key), None)
        if note:
            reviewed = LABELS[note["body"]["decision"]]
            if note["expires"] and note["expires"] <= now:
                reviewed = "Пора пересмотреть решение"
            rows += f"<p><b>{reviewed}</b></p>"
        if csrf and item["role"] != "viewer":
            options = "".join(
                f'<option value="{value}">{label}</option>'
                for value, (_, _, days, label) in CHOICES.items()
                if not days or item["role"] == "owner"
            )
            fields = (
                hidden("episode", key)
                + hidden("previous", note["id"] if note else 0)
                + '<label class="form-line">Решение'
                f'<select name="choice">{options}</select></label>'
                '<label class="ticket">Задача<input name="ticket" maxlength="22" '
                'placeholder="DEV-42" autocomplete="off"></label>'
                "<button>Сохранить</button>"
            )
            rows += form("review", csrf, item["id"], fields)
        rows += "</div>"
    if rows:
        rows = "<h3>Открытые эпизоды</h3>" + rows
    if notes:
        rows += '<details><summary>Журнал решений</summary><ul class="ledger">'
        for r in notes:
            note = r["body"]
            label = LABELS[note["decision"]]
            ticket = escape(note["ticket"] or "")
            rows += (
                f"<li><span>№ {r['episode']} · {label}<br><small>"
                f"{REASONS[note['reason']]} · {escape(r['actor'])}</small></span>{ticket}</li>"
            )
        rows += "</ul></details>"
    return rows


def settings(item, csrf):
    sid = item["id"]
    if not csrf or item["role"] != "owner":
        return ""
    body = ""
    proposal = item["pending"]
    if proposal:
        body += (
            f"<h3>Правила · {escape(proposal['from'])} → {escape(proposal['to'])}</h3>"
            f"<p>Сравнено выпусков {proposal['deployments']}. "
            f"Нарушений по правилам {proposal['before'].get('violation', 0)} → "
            f"{proposal['after'].get('violation', 0)}. Неполных проверок "
            f"{proposal['before'].get('insufficient_data', 0)} → "
            f"{proposal['after'].get('insufficient_data', 0)}.</p>"
            f"<p><code>{escape(proposal['digest'])}</code></p>"
        )
        for diff in proposal["rules"]:
            body += f"<b>{escape(diff['id'])}</b>"
            for label, key in (("Было", "before"), ("Станет", "after")):
                rule = diff[key]
                text = (
                    "нет правила"
                    if not rule
                    else (
                        f"{rule['kind']} · {rule['group'] or rule['id']}"
                        f" · минимум {rule['minimum']}"
                    )
                )
                body += f"<p>{label} · {escape(text)}</p>"
        body += form(
            "policy",
            csrf,
            sid,
            hidden("approval", proposal["approval"])
            + '<button name="choice" value="approve">Утвердить</button>'
            '<button class="alt" name="choice" value="reject">Отклонить</button>',
        )
    elif item["revert"]:
        body += form("rollback", csrf, sid, "<button>Сравнить с предыдущей политикой</button>")
    if not body:
        return ""
    return f'<details class="settings"><summary>Управление</summary>{body}</details>'


def learning(item):
    labels = {
        "waiting": "Ждём события",
        "live": "Поступают данные",
        "stale": "Нет связи",
        "degraded": "Сбой",
        "unavailable": "Снимок недоступен",
        "stopped": "Сбор завершён",
    }
    text = ""
    for ingress, stream in item["streams"].items():
        text += f"<h3>Трафик · {escape(ingress)}</h3><p>{labels[stream['delivery']]}</p>"
        if stream["delivery"] == "unavailable":
            continue
        style = "bad" if stream["open"] else "meta"
        text += (
            f'<p class="{style}">Запросов {stream["total"]} · в профиле групп {stream["learned"]} '
            f"· тревог {stream['alerts']} · разрывов {stream['gaps']}</p>"
        )
        text += rhythm_note(stream["rhythm"])
        if stream["history"]:
            text += "<details><summary>История обучения</summary><ul class=ledger>"
            for row in reversed(stream["history"]):
                tone, phase = PHASE[row["phase"]]
                text += f'<li>№ {row["index"]} <span class="{tone}">{phase}</span></li>'
            text += "</ul></details>"
    return text


DEMO_TITLES = {
    "staging": "Учебная сборка B",
    "docker-defense": "Бизнес-правила",
    "docker-web-onion": "Оба входа магазина",
    "docker-web": "Веб-вход магазина",
}


def scope_title(report, demo):
    if demo and report["environment"] in DEMO_TITLES:
        return DEMO_TITLES[report["environment"]]
    return escape(report["project"])


def focus(item, *, interactive=False, linked=False):
    report = item["report"]
    notes = attention(report, compact=True)
    if not notes:
        return ""
    link = ""
    if interactive or linked:
        path = (
            f"/console/report/{item['id']}/{report['sequence']}"
            if interactive
            else f"report-{item['id']}-{report['sequence']}.html"
        )
        link = f'<a href="{path}#checks">Решения и источники</a>'
    return f'<div class="decision">{notes}{link}</div>'


def render_item(item, csrf, now, linked=False, highlighted=False):
    report = item["report"]
    sid = item["id"]
    tone, label = STATUS[item["status"]]
    if item["status"] == 1 and item["missing"]:
        label = "Нарушение и пропуск"
    access = report["checks"]
    rows = ""
    for profile, transport in report["transport"].items():
        checks = [r for r in access if r["ingress"] == profile]
        matched = sum(r["status"] == "passed" for r in checks)
        waf = (
            "WAF при выпуске проверен"
            if profile in waf_evidence(report)
            else "В выпуске нет отчёта WAF"
        )
        route = {
            "simulation": "Имитация",
            "local-http": "Локальный HTTP",
            "isolated-tor": "Изолированный Tor",
            "unknown": "Транспорт не проверен",
            "unavailable": "Вход недоступен",
        }[transport["route"]]
        rows += (
            f"<li><span><b>{escape(profile.capitalize())}</b><br><small>{route}</small></span>"
            f'<span class="route-note"><span class="count">{matched} из {len(checks)}</span>'
            f"<small>{waf}</small></span></li>"
        )
    title = scope_title(report, linked)
    if not gate(report) and transport_gap(report):
        label, tone = "Права подтверждены · транспорт не проверен", "gap"
    policy = f" · правила {escape(item['policy'])}" if item["policy"] else ""
    role = f" · {ROLE[item['role']]}" if csrf else ""
    notes = decisions(item, csrf, now)
    open_detail = " open" if item["status"] and not notes else ""
    urgent = "" if highlighted else focus(item, interactive=bool(csrf), linked=linked)
    commerce = ""
    if report.get("activity"):
        count = sum(len(a["window"]["checks"]) for a in report["activity"].values())
        failed = sum(len(a["failed"]) for a in report["activity"].values())
        deviations = sum(
            r["status"] == "deviation"
            for a in report["activity"].values()
            for r in a["analysis"].values()
        )
        commerce = (
            f"<h3>Операции магазина</h3><p>Совпало {count - failed} из {count}."
            f" Отклонений в выборке {deviations}.</p>"
        )
    return f"""
<section id="scope-{sid}">
<div class="line"><strong class="stamp {tone}">{label}</strong>
<span class="pill">{escape(report["environment"])}{role}</span></div>
<h2 class="scope-name">{title}</h2>
<p class="meta">{escape(report["build"])} · {escape(report["deployment"])}{policy}</p>{urgent}
<div class="columns"><div>
<h3>Права по входам</h3><ul class="ledger">{rows}</ul>{commerce}{notes}
<details{open_detail}><summary>Результаты проверок</summary>
{render_checks(report, f"checks-{sid}")}{render_controls(report)}</details>
</div><div>{timeline(item, bool(csrf), linked)}
{learning(item)}{settings(item, csrf)}</div></div></section>"""


def render(data, *, csrf: str | None = None, notice: str = "", demo=False):
    projects = data["projects"]
    issues = sum(i["status"] == 1 for i in projects)
    missing = sum(i["missing"] for i in projects)
    clean = sum(i["status"] == 0 for i in projects)
    at = datetime.fromtimestamp(data["at"], UTC).strftime("%d.%m.%Y %H:%M")
    links = ""
    for item in projects:
        report = item["report"]
        text = scope_title(report, demo)
        if not demo:
            text += " · " + escape(report["environment"])
        links += f'<a href="#scope-{item["id"]}">{text}</a>'
    logout = form("logout", csrf, 0, '<button class="alt">Выйти</button>') if csrf else ""
    heading = "Сводка защиты"
    intro = "Последние выпуски по окружениям. Первыми показаны те, где нужна проверка."
    if demo:
        intro = "В учебной сборке B магазина MyShop есть нарушение. Сборку C проверили в Docker."
    overlap = ""
    if issues + missing + clean > len(projects):
        overlap = '<p class="meta">В одном выпуске могут быть и нарушение, и пропуск проверки.</p>'
    lead = focus(projects[0], interactive=bool(csrf), linked=demo) if len(projects) == 1 else ""
    if lead:
        report = projects[0]["report"]
        lead = f"<b>{escape(report['build'])} · {escape(report['deployment'])}</b>" + lead
    content = f"""
<div class="line"><span>Срез на {at} UTC</span>{logout}</div>
<h1>{heading}</h1>
<p>{intro}</p>{lead}
{f'<aside role="status">{escape(notice)}</aside>' if notice else ""}
<dl class="readouts" aria-label="Число окружений по результату проверки">
<div><dt>Нарушения</dt><dd class="bad">{issues}</dd></div>
<div><dt>Пропуски</dt><dd class="gap">{missing}</dd></div>
<div><dt>Пройдено</dt><dd class="ok">{clean}</dd></div>
</dl>{overlap}<nav aria-label="Окружения">{links}</nav>
{"".join(render_item(item, csrf, data["at"], demo, highlighted=bool(lead)) for item in projects)}
<footer>Только проверенные сценарии. Оценка разработчика сохраняется отдельно.
Для подтверждения исправления нужен повторный тест.</footer>"""
    return page(
        "Сводка защиты · Panicless", "Контроль выпусков", content, styles=STYLES, forms=bool(csrf)
    )


def export(state: Path, out: Path, grants: list[Grant] | None = None):
    data = snapshot(state, grants)
    publish_pair(out, "index", data, render(data))
    return len(data["projects"])
