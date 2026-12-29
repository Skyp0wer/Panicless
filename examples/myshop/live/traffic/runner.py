"""Read the local monitor or exercise isolated histories on the built-in MyShop."""

import subprocess
import sys
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from uuid import uuid4

from panicless.inputs import unique_json
from panicless.page import page
from panicless.stream.checkpoint import LIMIT
from panicless.stream.model import SCOPE, SIZE, Phase
from panicless.stream.monitor import Snapshot
from panicless.stream.report import dashboard, fmt

from .. import isolated as acceptance_lab
from ..defense.lab import checked, reference, running_image, snapshot
from ..gateway import compose
from ..runner import write_json
from .proof import OrderPauseCheck, PauseCheck, UnexpectedStep

HERE = Path(__file__).resolve().parent


def require(condition):
    if not condition:
        raise ValueError("Incomplete MyShop observations")


def read_local() -> Snapshot:
    port = acceptance_lab.port("observer", checked(compose("port", "observer", "8090")).strip())
    with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
        client.request("GET", "/snapshot.json")
        response = client.getresponse()
        require(response.status == 200 and response.getheader("Cache-Control") == "no-store")
        body = response.read(LIMIT + 1)
    require(len(body) <= LIMIT)
    result = Snapshot.model_validate(unique_json(body))
    require(result.state.scope == SCOPE)
    return result


@contextmanager
def isolated(*, disabled: bool = False):
    name = "panicless-stream-" + uuid4().hex[:12]

    files = ["-f", str(HERE / "compose.yaml")]
    if disabled:
        files += ["-f", str(HERE / "off.yaml")]

    def command(*args, timeout=60):
        return subprocess.run(
            [*acceptance_lab.command(name, files), *args],
            cwd=HERE,
            env=acceptance_lab.environment(),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    try:
        checked(command("up", "-d", "--no-build"))
        yield command
    finally:
        checked(command("down", "--timeout", "3", "--volumes"))


def unexpected_visits(state):
    return [
        row.index
        for row in state.history
        if not (
            row.values.values["checkout"] == row.values.values["export"] == 1
            and not any(row.values.values[k] for k in ("failed", "rejected", "edge", "other"))
        )
    ]


class StepMismatch(ValueError):
    """Only keep bounded indicators from the validated, built-in observer."""

    def __init__(self, result: Snapshot, *, gaps: int, expected=None):
        super().__init__("Unexpected MyShop observation")
        state = result.state
        plan = dict(gaps=gaps)
        if expected is not None:
            count, phase, learned = expected
            plan.update(groups=count, phase=phase, learned=learned)
        self.details = dict(
            expected=plan,
            observed=dict(
                groups=state.groups,
                phase=state.last.phase if state.last else None,
                learned=state.learned,
                excluded=state.excluded,
                gaps=state.gaps,
                invalid=state.invalid,
                discarded=state.discarded,
                alerts=state.alerts,
                partial=result.partial,
                paused=result.paused_total,
                delivery=result.delivery,
                guard=result.guard,
                orders_guard=result.orders_guard,
                sequenced=result.sequenced,
                storage_ok=result.storage_ok,
            ),
            recent=[
                dict(
                    group=row.index, phase=row.phase, metrics=sorted(c.metric for c in row.changes)
                )
                for row in state.history
                if not row.learned
            ],
        )
        if expected is not None:
            self.details["observed"]["unexpected_visits"] = unexpected_visits(state)


def sample(
    command, stage: str, *, gaps: int = 0, expected: tuple[int, Phase, int] | None = None
) -> Snapshot:
    raw = checked(command("exec", "-T", "shop", "python", "-B", "journey.py", stage))
    require(len(raw) <= LIMIT)
    result = Snapshot.model_validate(unique_json(raw))
    state = result.state
    require(state.scope == SCOPE)
    if (
        result.partial
        or result.delivery != "live"
        or not result.sequenced
        or result.guard is not True
        or result.orders_guard is not True
        or not result.storage_ok
        or state.gaps != gaps
        or state.invalid
        or state.discarded
    ):
        raise StepMismatch(result, gaps=gaps, expected=expected)
    return result


def step(command, stage: str, count: int, phase: Phase, learned: int, *, gaps: int = 0) -> Snapshot:
    expected = count, phase, learned
    result = sample(command, stage, gaps=gaps, expected=expected)
    state = result.state
    if not (
        result.total == count * SIZE
        and not result.paused_total
        and state.last
        and state.last.phase == phase
        and state.learned == learned
        and not unexpected_visits(state)
    ):
        raise StepMismatch(result, gaps=gaps, expected=expected)
    return result


def same_installation(command, expected):
    require(snapshot(command, audit="Off") == expected["reference"])
    require(running_image(command, "observer") == expected["observer"])
    queue = checked(command("exec", "-T", "observer", "cat", "/proc/sys/net/unix/max_dgram_qlen"))
    require(queue.strip() == "512")
    config = checked(command("exec", "-T", "waf", "cat", "/etc/nginx/conf.d/traffic.conf"))
    require(config.strip() == (HERE / "traffic.conf.template").read_text().strip())


def artifact(base: Path, name: str, result: Snapshot):
    (base / f"{name}.html").write_text(dashboard(result), encoding="utf-8")
    write_json(base / f"{name}.json", result.model_dump())


class BuyerIssue(ValueError):
    def __init__(self, data):
        super().__init__("Unexpected response during an ordinary visit")
        require(isinstance(data, list) and 1 <= len(data) <= 2)
        self.steps = [UnexpectedStep.model_validate(row).model_dump() for row in data]


def policy_test(command, stage: str):
    process = command("exec", "-T", "shop", "python", "-B", "safety.py", stage)
    if stage == "buyers" and process.returncode == 3:
        require(len(process.stdout) <= 256)
        raise BuyerIssue(unique_json(process.stdout))
    raw = checked(process)
    require(len(raw) <= 1024)
    return unique_json(raw)


def protection(base: Path, info: dict):
    info["stage"] = "одно дополнительное действие из двадцати"
    with isolated() as command:
        stable = step(command, "stable", 24, "normal", 24)
        same_installation(command, info)
        subtle = step(command, "subtle", 36, "alert", 35)
        changes = {c.metric: c for c in subtle.state.last.changes}
        require(
            not stable.state.alerts
            and subtle.state.alerts == 1
            and subtle.state.open_alert
            and set(changes) == {"catalog", "session"}
            and all(c.against == "sustained" for c in changes.values())
            and changes["session"].expected == 3
            and changes["session"].support.recent == [4] * 12
            and changes["session"].support.groups == 24
            and all(row.phase == "normal" for row in subtle.state.history[-12:-1])
        )
        artifact(base, "subtle", subtle)
        during = step(command, "normal", 37, "alert", 35)
        one = step(command, "return", 38, "recovering", 35)
        two = step(command, "return", 39, "recovered", 35)
        require(
            two.state.alerts == 1
            and not two.state.open_alert
            and during.state.active == one.state.active == two.state.active == subtle.state.active
        )
        info["subtle"] = dict(
            groups=two.state.groups,
            detected=subtle.state.last.index,
            expected=changes["session"].expected,
            observed=changes["session"].support.average,
            paused=two.paused_total,
        )
        info["stage"] = "автопауза выгрузки и изоляция покупателей"
        decision = PauseCheck.model_validate(policy_test(command, "cooldown"))
        final = sample(command, "read")
        require(
            final.total == 40 * SIZE
            and final.state.active == two.state.active
            and final.paused_total == final.paused_exports == final.recent.paused_exports == 2
            and final.state.last.values.values["edge"] == 2
            and final.state.last.values.values["rejected"] == 6
            and final.state.last.values.values["failed"] == 0
            and not final.state.last.learned
        )
        artifact(base, "cooldown", final)
        info["cooldown"] = decision.model_dump()
        checked(command("restart", "--timeout", "4", "observer"))
        saved = sample(command, "read", gaps=1)
        require(
            saved.state == final.state.model_copy(update={"gaps": 1})
            and saved.recent.paused_total == 0
        )
        same_installation(command, info)
        info["subtle"]["total_requests"] = final.total
        info["subtle"]["total_orders"] = final.state.groups
        info["subtle"]["total_alerts"] = final.state.alerts
        info["subtle"]["total_paused"] = final.paused_exports
    info["stage"] = "отключение только автопаузы"
    with isolated(disabled=True) as command:
        off = policy_test(command, "disabled")
        require(off == [403] * 4)
        info["disabled"] = off
        info["orders_disabled"] = check_controls(command, active=False)


def check_controls(command, *, active: bool):
    result = policy_test(command, "order-offline" if active else "order-disabled")
    expected = {
        key: [code] * 3 + [429 if active else code]
        for key, code in (("invalid", 422), ("missing", 404), ("stale", 401))
    }
    require(result == {**expected, "guests": [401] * 4})
    return result


def precision(base: Path, info: dict):
    # Replay identical, observed groups instead of manufacturing a difference
    # between releases by giving them different traffic or timing.
    from bench.calibration import Dev2

    info["stage"] = "короткое и устойчивое изменение"
    with isolated() as command:
        warm = step(command, "start", 5, "ready", 5)
        same_installation(command, info)
        pair = step(command, "pair", 7, "watch", 5)
        ordinary = step(command, "return", 8, "normal", 6)
        triple = step(command, "triple", 11, "alert", 6)
        normal = step(command, "settle", 13, "recovered", 6)
        previous = Dev2(scope=SCOPE)
        for row in pair.state.history:
            previous.score(row.values, row.at, continuous=row.index > 1)
        require(
            previous.alerts == 1
            and previous.last.phase == "alert"
            and pair.state.active == warm.state.active
            and not ordinary.state.alerts
            and triple.state.alerts == normal.state.alerts == 1
            and not normal.state.open_alert
            and normal.state.active == ordinary.state.active
            and [r.phase for r in normal.state.history[5:]]
            == ["watch", "watch", "normal", "watch", "watch", "alert", "recovering", "recovered"]
            and {c.metric for c in triple.state.last.changes} == {"session"}
        )
        artifact(base, "brief", pair)
        artifact(base, "persistent", triple)
        info["stage"] = "пауза повторов и исправление заказа"
        decision = OrderPauseCheck.model_validate(policy_test(command, "order-cooldown"))
        final = sample(command, "read")
        values = final.state.last.values.values
        require(
            final.total == 14 * SIZE
            and final.state.active == normal.state.active
            and final.paused_total == final.recent.paused_total == values["edge"] == 2
            and final.paused_order_reads == final.paused_checkouts == 1
            and values["orders"] == values["checkout"] == 7
            and values["rejected"] == 9
            and not values["failed"]
            and not final.state.last.learned
            and final.state.alerts == 1
        )
        artifact(base, "order-cooldown", final)
        checked(command("restart", "--timeout", "4", "observer"))
        saved = sample(command, "read", gaps=1)
        require(
            saved.state == final.state.model_copy(update={"gaps": 1})
            and not saved.recent.paused_total
        )
        same_installation(command, info)
        info["order_cooldown"] = decision.model_dump()
        info["precision"] = dict(
            requests=final.total,
            orders=normal.state.groups + decision.added,
            alerts=final.state.alerts,
            short_dev2=previous.alerts,
            short=pair.state.alerts,
            confirmed=triple.state.last.index,
            recovered=normal.state.last.index,
            orders_paused=final.paused_order_reads,
            checkout_paused=final.paused_checkouts,
        )


def exercise(base: Path, info: dict):
    info["stage"] = "проверка образов MyShop"
    info["reference"] = reference()
    info["observer"] = running_image(compose, "observer")
    same_installation(compose, info)
    with isolated() as command:
        info["stage"] = "первая история"
        warm = step(command, "start", 5, "ready", 5)
        same_installation(command, info)
        require(warm.state.active.mean.values["catalog"] == 10 and not warm.state.alerts)
        stable = step(command, "normal", 6, "normal", 6)
        profile = stable.state.active
        require(
            9 < profile.mean.values["catalog"] < 10 and stable.state.initial == warm.state.active
        )
        info["stage"] = "два изменения состава потока"
        first = step(command, "shift", 7, "watch", 6)
        alert = step(command, "shift", 8, "alert", 6)
        require(
            first.state.active == alert.state.active == profile
            and not first.state.alerts
            and alert.state.open_alert
            and alert.state.alerts == 1
            and {c.metric for c in alert.state.last.changes} == {"catalog", "session"}
        )
        artifact(base, "alert", alert)
        info["stage"] = "локальная оценка владельца"
        review = ("exec", "-T", "observer", "python", "-B", "service.py", "--review")
        for _ in range(2):
            checked(command(*review, "8", "exercise"))
        require(command(*review, "8", "sale").returncode == 2)
        require(command(*review, "7", "exercise").returncode == 2)
        marked = step(command, "read", 8, "alert", 6)
        require(
            len(marked.state.reviews) == 1
            and marked.state.reviews[0].reason == "exercise"
            and marked.state.model_dump(exclude={"reviews"})
            == alert.state.model_dump(exclude={"reviews"})
        )
        artifact(base, "reviewed", marked)
        info["reviewed"] = marked.state.reviews[0].index
        info["stage"] = "перезапуск с открытым отклонением"
        checked(command("restart", "--timeout", "4", "observer"))
        restarted = step(command, "read", 8, "alert", 6, gaps=1)
        require(
            restarted.state == marked.state.model_copy(update={"gaps": 1}) and restarted.minute == 0
        )
        info["stage"] = "восстановление"
        one = step(command, "return", 9, "recovering", 6, gaps=1)
        two = step(command, "return", 10, "recovered", 6, gaps=1)
        require(
            one.state.open_alert
            and not two.state.open_alert
            and one.state.active == two.state.active == profile
        )
        final = step(command, "normal", 11, "normal", 7, gaps=1)
        require(final.state.alerts == 1 and final.state.initial == warm.state.initial)
        require(final.state.active != profile and final.state.excluded == 4)
        artifact(base, "resumed", final)
        info["stage"] = "доступность без наблюдателя"
        checked(command("stop", "--timeout", "4", "observer"))
        result = unique_json(
            checked(command("exec", "-T", "shop", "python", "-B", "journey.py", "absent"))
        )
        require(result == {"catalog": 200, "controls": [200, 403, 200]})
        info["offline"] = result
        offline = policy_test(command, "offline")
        require(offline == [403, 403, 403, 429])
        info["guard_offline"] = offline
        info["orders_offline"] = check_controls(command, active=True)
        info["stage"] = "возврат к первичному эталону"
        checked(
            command(
                "run",
                "--rm",
                "-T",
                "--no-deps",
                "observer",
                "python",
                "-B",
                "service.py",
                "--restore-initial",
            )
        )
        checked(command("start", "observer"))
        restored = step(command, "read", 11, "normal", 5, gaps=2)
        require(
            restored.state.active == warm.state.initial
            and restored.state.resets == 1
            and restored.state.history == final.state.history
        )
        require(restored.state.reviews == marked.state.reviews)
        repeat = step(command, "shift", 12, "watch", 5, gaps=2)
        match = repeat.state.neighbor(repeat.state.last, repeat.at)
        require(match == marked.state.reviews[0] and not repeat.state.open_alert)
        repeated = step(command, "shift", 13, "alert", 5, gaps=2)
        require(repeated.state.alerts == 2 and repeated.state.open_alert)
        require(repeated.state.neighbor(repeated.state.last, repeated.at) == match)
        artifact(base, "recognized", repeated)
        info["recognized"] = match.index
        same_installation(command, info)
    info["stage"] = "вторая история"
    with isolated() as command:
        other = step(command, "alternate", 5, "ready", 5)
        same_installation(command, info)
        require(other.state.active.mean.values["catalog"] == 1)
        ordinary = step(command, "shift", 6, "normal", 6)
        alternate = step(command, "shift", 7, "normal", 7)
        require(not alternate.state.alerts and not alternate.state.excluded)
        for a, b in ((first, ordinary), (alert, alternate)):
            require(
                all(
                    a.state.last.values.values[k] == v
                    for k, v in b.state.last.values.values.items()
                    if k not in ("pace", "latency")
                )
            )
        artifact(base, "alternate", alternate)
    protection(base, info)
    precision(base, info)
    observed = info["precision"]
    same_installation(compose, info)
    info.update(
        requests=repeated.total
        + alternate.total
        + info["subtle"]["total_requests"]
        + observed["requests"],
        orders=repeated.state.groups
        + alternate.state.groups
        + info["subtle"]["total_orders"]
        + observed["orders"],
        first=[r.phase for r in repeated.state.history],
        alternate=[r.phase for r in alternate.state.history],
        alerts=[
            repeated.state.alerts,
            alternate.state.alerts,
            info["subtle"]["total_alerts"],
            observed["alerts"],
        ],
        paused=dict(
            export=info["subtle"]["total_paused"],
            orders=observed["orders_paused"],
            checkout=observed["checkout_paused"],
        ),
        restart=True,
        rollback=True,
        stage="готово",
    )
    (base / "traffic-test.html").write_text(summary(info, alert, alternate), encoding="utf-8")


def summary(info, a, b):
    key = "session"
    first = fmt(key, a.state.active.mean.values[key])
    second = fmt(key, b.state.initial.mean.values[key])
    observed = fmt(key, a.state.last.values.values[key])
    wait, remaining = info["cooldown"]["retry_after"]
    body = f"""<h1>Что остановил прокси MyShop</h1>
<p>Прокси остановил четыре повтора. Покупатель сразу смог исправить заказ
и вернуться к списку после входа. Менеджер дважды скачал CSV с новым заказом.</p>
<div class="stats"><b>{info["orders"]} заказов</b>
<span>{info["requests"]} запросов в четырёх профилях</span><span>Веб · сборка C</span></div>
<h2>Список и оформление заказов</h2>
<p>После трёх одинаковых отказов за 30 с прокси вернул 429.
Пауза длится до 15 с и касается только повтора в этой сессии.</p>
<table><thead><tr><th>Повтор</th><th>Как продолжил покупатель</th></tr></thead><tbody>
<tr><td>Список после выхода<br>401 × 3 → 429</td><td>Вошёл заново · 200</td></tr>
<tr><td>Неверное количество<br>422 × 3 → 429</td><td>Исправил заказ · 201</td></tr>
</tbody></table>
<p>В списке появился ровно один новый заказ. Та же ошибка в другой сессии
дошла до магазина. После истечения паузы исходные запросы снова получили 401 и 422.</p>
<h2>Выгрузка CSV</h2>
<p>Магазин три раза за 30 с отказал в выгрузке. Два следующих запроса получили
429 от прокси. Записей о них в журнале экспорта магазина не появилось.</p>
<table><thead><tr><th>Проверка</th><th>Результат</th></tr></thead><tbody>
<tr><td>Осталось до повтора</td><td>{wait} → {remaining} с</td></tr>
<tr><td>Покупка в той же сессии</td><td class="ok">201 · оформлена</td></tr>
<tr><td>Экспорт менеджера</td><td class="ok">200 · дважды</td></tr>
<tr><td>Другой просмотрщик</td><td>403 · отказ магазина</td></tr>
<tr><td>Гость</td><td>401 · нужен вход</td></tr>
<tr><td>Через 15 секунд</td><td>403 · снова отвечает магазин</td></tr>
</tbody></table>
<p>Без наблюдателя все три правила сработали. С выключенными паузами
магазин сам вернул 403, 401, 422 и 404. Гости во всех случаях получили 401.</p>
<h2>Краткий всплеск</h2>
<p>Две группы подряд доля проверок сессии выросла с 15% до 45%.
При повторном разборе этих же групп версия dev2 подняла тревогу. Новая версия
дождалась следующей группы. Когда доля вернулась к 15%, тревоги не было.
Когда всплеск повторился трижды подряд, модель сообщила об отклонении.
Все 13 покупок и выгрузок прошли.</p>
<h2>Слабый сдвиг</h2>
<p>После 24 обычных групп в каждой следующей группе заменили один просмотр каталога
проверкой сессии. Доля проверок выросла с 15% до 20%. На двенадцатой такой группе
модель открыла тревогу. Покупки и разрешённые выгрузки продолжились. Две обычные группы
закрыли тревогу. За все 39 групп этой серии прокси никого не остановил.</p>
<h2>Две разные истории</h2>
<p>Один и тот же состав запросов получил разные оценки после обучения.</p>
<h2>Доля проверок сессии</h2>
<p>В двух группах подряд доля составила {observed}. Поменялось только соотношение
просмотров каталога и проверок сессии. Все запросы были разрешены.</p>
<table><thead><tr><th>История</th><th>Привычно</th><th>Оценка</th></tr></thead>
<tbody><tr><td>Больше просмотров каталога</td><td>{first}</td>
<td><a class="bad" href="alert.html">Отклонение</a></td></tr>
<tr><td>Частая проверка сессии</td><td>{second}</td>
<td><a class="ok" href="alternate.html">Привычно</a></td></tr></tbody></table>
<h2>Что было дальше</h2>
<p>После перезапуска первое отклонение осталось открытым. Две обычные группы
подтвердили восстановление. <a href="resumed.html">Обучение продолжилось</a>.
Эталон за период отклонения и восстановления сохранился.</p>
<h2>Повторная проверка</h2>
<p>Владелец отметил группу № {info["reviewed"]} как плановую проверку. После перезапуска
и отката модель узнала похожую группу и показала эту отметку. При повторении сдвига
появилась вторая тревога. <a href="recognized.html">Смотреть разбор</a></p>
<aside><b>Наблюдатель выключен</b><p>Каталог вернул 200, контрольные операции WAF
дали 200 → 403 → 200. После запуска проверен откат к исходному профилю.</p></aside>
<footer>Локальный эксперимент на MyShop · веб · сборка C. Постоянный профиль
в эксперименте не участвует. <a href="traffic-test.json">Протокол JSON</a></footer>"""
    return page("Проверка обучения MyShop · Panicless", "MyShop · Проверка обучения", body)


def run_traffic(base: Path, *, test: bool) -> int:
    print(f"Артефакты: {base}", flush=True)
    info = {"stage": "чтение профиля", "exit": 2}
    try:
        base.mkdir(mode=0o700, parents=True)
        if test:
            exercise(base, info)
            alerts = " / ".join(map(str, info["alerts"]))
            print(
                f"MyShop · {info['requests']} запросов · отклонений {alerts} · "
                f"остановлено повторов {sum(info['paused'].values())} · "
                "перезапуск, восстановление и откат пройдены"
            )
        else:
            result = read_local()
            artifact(base, "traffic", result)
            print(
                f"MyShop · поток {result.delivery} · запросов {result.total} · "
                f"групп в профиле {result.state.learned} · отклонений {result.state.alerts} · "
                f"остановлено повторов {result.paused_total} "
                f"(CSV {result.paused_exports}, список {result.paused_order_reads}, "
                f"оформление {result.paused_checkouts})"
            )
            require(result.delivery == "live" and result.storage_ok)
        info["exit"] = 0
    except (OSError, ValueError, HTTPException, subprocess.SubprocessError) as error:
        if isinstance(error, StepMismatch):
            info["mismatch"] = error.details
        print(f"Неполные данные. Проверьте этап «{info['stage']}».", file=sys.stderr)
    if test and base.is_dir():
        write_json(base / "traffic-test.json", info)
    return info["exit"]
