"""Minimal guided setup and repeatable non-interactive CLI for one installation."""

import json
import sqlite3
import sys
from http.client import HTTPException
from pathlib import Path

from ..stream.report import timing_message
from . import discovery, jobs, panel, preflight, profiles, revision, rollout, vault, watch
from .adapters import nginx, write_sdk
from .engine import Engine, activate, receipt
from .health import report
from .routes import Bindings
from .settings import Listener, Origin, SetupError, Site, initialize

ACTIONS = {
    "preflight": "Проверить Docker, сеть и локальные образы до запуска",
    "refresh": "Обновить защиту или вернуть прежние образы защиты с проверкой сервисов",
    "snapshot": "Сохранить историю, очередь и профили установки",
    "reinstate": "Проверить и восстановить снимок в новый каталог",
    "panel": "Открыть доступ к локальной панели этой установки",
    "deploy": "Обработать завершённый выпуск или поставить его в очередь",
    "watch": "Следить за проверками и доступностью в текущем процессе",
    "journal": "Просмотреть локальные уведомления наблюдателя",
    "discover": "Получить черновик действий из локального OpenAPI JSON",
    "insights": "Проверить оценку ограничений, роли и время операций",
    "mode": "Изменить режим одного входа с проверкой результата",
    "proxy": "Создать секцию для существующего Nginx",
    "sdk": "Сохранить автономный адаптер приложения",
    "init": "Настроить локальный вход в приложение",
    "up": "Запустить сервисы и проверить весь локальный путь",
    "doctor": "Проверить приложение, запрет WAF и поступление новых сигналов",
    "status": "Прочитать состояние без запросов к приложению",
    "down": "Остановить установку. Учебный MyShop потеряет заказы и сессии из памяти",
}


def register(commands):
    for action, help_text in ACTIONS.items():
        cmd = commands.add_parser(action, help=help_text, description=help_text)
        if action != "reinstate":
            cmd.add_argument(
                "--config",
                type=Path,
                default=None if action == "preflight" else Path("panicless.json"),
                help="Файл этой установки (по умолчанию panicless.json)",
            )
        cmd.add_argument("--json", action="store_true", help="Сводка для скрипта")
        if action == "refresh":
            cmd.add_argument(
                "--allow-rebind",
                action="store_true",
                help="Разрешить перенос порта с простоем при изменении постоянного входа",
            )
            options = cmd.add_mutually_exclusive_group()
            options.add_argument(
                "--build", action="store_true", help="Разрешить сборку новых образов"
            )
            options.add_argument("--rollback", action="store_true", help="Вернуть прошлые образы")
            options.add_argument(
                "--recover", action="store_true", help="Завершить прерванный возврат"
            )
        elif action == "snapshot":
            cmd.add_argument("--out", type=Path, required=True, help="Новый каталог для копии")
        elif action == "reinstate":
            cmd.add_argument("--source", type=Path, required=True, help="Проверенная копия")
            cmd.add_argument("--sha256", required=True, help="Сумма из доверенной записи")
            cmd.add_argument("--to", type=Path, required=True, help="Новый каталог установки")
        elif action == "panel":
            cmd.add_argument("--port", default=0, type=int, help="Локальный порт, 0 автоматически")
            cmd.add_argument("--access", type=Path, help="Имена и роли этой установки")
        elif action == "init":
            cmd.add_argument(
                "--yes", "-y", action="store_true", help="Использовать параметры без вопросов"
            )
            group = cmd.add_mutually_exclusive_group()
            group.add_argument(
                "--example", choices=["myshop"], help="Встроенное учебное приложение"
            )
            group.add_argument(
                "--upstream", metavar="http://service:8000", help="Ваш внутренний сервис"
            )
            cmd.add_argument("--routes", type=Path, help="Локальные привязки действий и ролей")
            cmd.add_argument("--network", help="Выделенная сеть сервиса Docker")
            cmd.add_argument("--health", default="/health", help="Безопасный GET с ответом 200")
            cmd.add_argument(
                "--name",
                "--project",
                dest="project",
                help="Латиница в нижнем регистре, цифры и дефис",
            )
            cmd.add_argument("--environment", default="local", help="Окружение")
            cmd.add_argument("--ingress", choices=["web", "onion", "both"])
            for prefix in ("", "onion-"):
                cmd.add_argument(
                    "--" + prefix + "port",
                    type=int,
                    default=0,
                    help="Локальный порт приложения, 0 автоматически",
                )
                cmd.add_argument(
                    "--" + prefix + "panel-port",
                    type=int,
                    default=0,
                    help="Локальная сводка, 0 автоматически",
                )
        elif action == "deploy":
            cmd.add_argument("--release", type=Path, help="Локальный каталог фактов CI")
            cmd.add_argument("--project-file", type=Path, help="Проверенные привязки тестов CI")
            cmd.add_argument(
                "--queue", action="store_true", help="Только поставить в очередь watch"
            )
            cmd.add_argument("--sequence", type=int, help="Номер демонстрационного выпуска MyShop")
            cmd.add_argument("--deployment", help="Метка демонстрационного выпуска MyShop")
            cmd.add_argument("--build", help="Метка учебной сборки C")
        elif action == "journal":
            cmd.add_argument("--acknowledge", help="Подтвердить разбор отклонённых записей")
        elif action == "watch":
            mode = cmd.add_mutually_exclusive_group()
            mode.add_argument("--once", action="store_true", help="Выполнить один проход")
            mode.add_argument("--cycles", type=int, help="Ограничить число проходов")
            cmd.add_argument("--interval", type=int, default=30, help="Секунды между проходами")
            cmd.add_argument(
                "--repair", action="store_true", help="Запускать остановившиеся сервисы"
            )
        elif action == "discover":
            cmd.add_argument(
                "--openapi", type=Path, required=True, help="Локальный файл без внешних ссылок"
            )
            cmd.add_argument("--out", type=Path, required=True, help="Новый файл маршрутов")
            cmd.add_argument("--health", default="/health", help="Исключить проверку готовности")
        elif action in ("mode", "insights"):
            cmd.add_argument("--ingress", choices=["web", "onion"], default="web")
            if action == "insights":
                cmd.add_argument("--target", choices=["protect", "strict"], default="protect")
            else:
                cmd.add_argument("target", choices=["observe", "learn", "protect", "strict"])
                cmd.add_argument("--approve", help="Текущий код подтверждения из insights")
        elif action == "proxy":
            cmd.add_argument("--ingress", choices=["web", "onion"], default="web")
            cmd.add_argument(
                "--shared-network-namespace",
                action="store_true",
                help="Nginx использует сетевое пространство контейнера входа",
            )
            cmd.add_argument(
                "--keepalive",
                action="store_true",
                help="Показать upstream для http и location для server с пулом соединений",
            )
        elif action == "sdk":
            cmd.add_argument("language", choices=["python", "node"])
            cmd.add_argument("--out", type=Path, required=True, help="Новый файл")
        elif action in ("up", "preflight"):
            cmd.add_argument(
                "--offline", action="store_true", help="Только готовые образы из локального кэша"
            )
        elif action == "down":
            cmd.add_argument(
                "--purge",
                action="store_true",
                help="Безвозвратно удалить тома профилей этой установки и прошлых выпусков",
            )


def ask(question, default):
    return input(f"{question} [{default}] ").strip() or default


def setup(args):
    wizard = sys.stdin.isatty() and not (args.yes or args.json)
    if wizard and not (args.upstream or args.example):
        chosen = ask("Введите myshop или http://сервис:порт", "myshop")
        if chosen != "myshop":
            args.upstream = chosen
    if args.upstream:
        if wizard:
            if not args.upstream.startswith("http://host.docker.internal:") and not args.network:
                args.network = ask("Выделенная сеть Docker", "")
            args.health = ask("Путь проверки готовности", args.health)
        origin = Origin(upstream=args.upstream, network=args.network, health=args.health)
    else:
        origin = Origin(
            example="myshop", upstream="http://app:8000", network=args.network, health=args.health
        )
    project = args.project or ("myshop" if origin.example else "app")
    if wizard and not args.project:
        project = ask("Имя проекта", project)
    ingress = args.ingress or (
        ask("Локальные входы web, onion или both", "web") if wizard else "web"
    )
    if ingress not in ("web", "onion", "both"):
        raise SetupError("Выберите web, onion или both.")
    listeners = {}
    if ingress in ("web", "both"):
        listeners["web"] = Listener(port=args.port, panel_port=args.panel_port)
    elif args.port or args.panel_port:
        raise SetupError("Укажите --onion-port и --onion-panel-port для onion.")
    if ingress in ("onion", "both"):
        listeners["onion"] = Listener(port=args.onion_port, panel_port=args.onion_panel_port)
    elif args.onion_port or args.onion_panel_port:
        raise SetupError("Выберите вход onion или both для портов onion.")
    c = initialize(
        args.config,
        project=project,
        environment=args.environment,
        origin=origin,
        bindings=Bindings.read(args.routes) if args.routes else None,
        listeners=listeners,
    )
    return dict(
        ok=True,
        kind="init",
        project=c.project,
        example=c.application.example,
        ingress=list(c.listeners),
    )


def execute(args):
    action = args.command
    if action == "preflight":
        return preflight.inspect(args.config, offline=args.offline)
    if action == "reinstate":
        return vault.restore(args.source, args.to, args.sha256)
    if action == "init":
        return setup(args)
    if action == "discover":
        return discovery.extract(args.openapi, args.out, args.health)
    if action == "sdk":
        return write_sdk(args.language, args.out)
    site = Site(args.config)
    with site.lock():
        if action not in ("refresh", "journal", "down"):
            revision.require_idle(site)
        if action == "snapshot":
            return vault.capture(site, args.out)
        if action == "journal":
            return watch.status(site, ack=args.acknowledge)
        if action == "deploy":
            value = jobs.prepare(site.config, args)
            if args.queue:
                jobs.enqueue(site, value)
                return dict(
                    ok=True,
                    kind="queued",
                    project=site.config.project,
                    deployment=value.release.deployment,
                )
        engine = Engine(site)
        running = receipt(site)
        if running is None and action == "down":
            return dict(ok=True, kind=action, project=site.config.project, purged=False)
        if running is None and action != "up":
            raise SetupError("Для этой установки нет запуска. Выполните panicless up.")
        if action in ("mode", "deploy") and not watch.wanted(site):
            raise SetupError("Установка остановлена. Выполните up.")
        stopping = action == "down" or (
            action == "refresh" and args.recover and not watch.wanted(site)
        )
        engine.connect(allow_legacy=stopping)
        if action == "refresh":
            return revision.run(
                engine,
                running,
                enabled=watch.wanted(site),
                build=args.build,
                rollback=args.rollback,
                allow_rebind=getattr(args, "allow_rebind", False),
                recover=args.recover,
            )
        if action == "deploy":
            pending = jobs.enqueue(site, value)
            try:
                return rollout.apply(engine, running, pending)
            except ValueError:
                if pending.is_file() and not pending.is_symlink():
                    pending.replace(jobs.private_dir(site.data / "rejected") / pending.name)
                raise
        if action == "down":
            watch.store_switch(site, False)
            # Stop both slots even with an interrupted migration or a damaged journal.
            engine.invoke(running, "down", "--remove-orphans", timeout=100)
            engine.confirm_down(running)
            if args.purge:
                engine.invoke(running, "down", "--volumes", timeout=100)
                engine.purge_profiles()
            return dict(ok=True, kind=action, project=site.config.project, purged=args.purge)
        if action == "mode":
            return discovery.choose(engine, running, args.ingress, args.target, args.approve)
        if action == "insights":
            return discovery.inspect(engine, running, args.ingress, args.target)
        if action == "proxy":
            return nginx(
                engine,
                running,
                args.ingress,
                shared=args.shared_network_namespace,
                keepalive=args.keepalive,
            )
        if action == "up":
            live = running is not None and watch.wanted(site)
            target = engine.prepare(offline=args.offline, keep_example=live)
            if running and running.config.application.example and not running.same_example(target):
                # An interrupted down can leave the in-memory shop running.
                engine.confirm_down(running)
            if live and running.config == target.config and running != target:
                return revision.switch(engine, running, target)
            running = target
            profiles.hydrate(engine, running)
            activate(engine, running)
            watch.store_switch(site, True)
        return report(engine, running, active=action != "status")


def print_result(result):
    if "error" in result:
        print(result["error"], file=sys.stderr)
        return
    if result["kind"] == "preflight":
        return preflight.display(result)
    if result["kind"] in ("snapshot", "reinstate"):
        print(f"{result['project']} · профилей {result['profiles']} · файлов {result['files']}")
        if result.get("sha256"):
            print(f"Сохраните SHA-256 отдельно от копии · {result['sha256']}")
        else:
            print("Восстановлено без запуска. Сверьте адреса, затем запустите up в новом каталоге.")
        return
    if result["kind"] in ("watch", "journal"):
        return watch.display(result)
    if result["kind"] == "queued":
        print(f"Выпуск {result['deployment']} ожидает проверки. Запустите panicless watch.")
        return
    if result["kind"] == "deploy":
        print(f"{result['project']} · {result['deployment']} · {result['build']}")
        print(
            f"Подтверждено {result['roles_passed']} · нарушений {result['violations']} · "
            f"не хватает {result['missing']}"
        )
        if not result["current_input"]:
            print("Поздний результат. Текущий выпуск сохранён.")
        if result["gate"] == 2:
            print("Проверка неполная. Сверьте входы и наличие доказательств.")
        print(result["report"])
        return
    if result["kind"] in ("discover", "insights"):
        return discovery.display(result)
    if result["kind"] == "sdk":
        print("Адаптер сохранён. Проверьте соответствие операций и прав приложения.")
        return
    if result["kind"] == "proxy":
        if service := result.get("network_service"):
            print(f"# Сетевое пространство сервиса {service}")
        if upstream := result.get("upstream"):
            print("# В блок http, вне server")
            print(upstream)
            print("# В нужный блок server")
        print(result["nginx"], end="")
        return
    print(result["project"])
    if result.get("example_update_pending"):
        print("Образ MyShop отличается от поставки CLI. Защита обновляется отдельно.")
        print("Для замены MyShop выполните down и up. При остановке пропадут заказы и сессии.")
    if result["kind"] == "refresh":
        print(
            {
                "updated": "Образы обновлены, проверки прошли.",
                "rollback": "Предыдущие образы возвращены, проверки прошли.",
                "recovered": "Прежняя версия восстановлена, проверки прошли.",
                "unchanged": "Образы не изменились.",
                "stopped": "Выбор образов восстановлен. Установка оставлена выключенной.",
            }[result["change"]]
        )
        if result["change"] in ("updated", "rollback", "recovered"):
            if result.get("continuous_entry"):
                print("Постоянный вход сохранил локальный порт.")
            else:
                print("Порт перепривязан. Проверьте адрес входа.")
            if result.get("lost_gateway"):
                print("Остановился шлюз на входе " + ", ".join(result["lost_gateway"]) + ".")
                print("Возможен перерыв обслуживания. Проверьте заказы и временные ограничения.")
            print("При смене контейнеров часть событий могла не попасть в профиль.")
    if result["kind"] == "init":
        print("Настройки сохранены. Следом выполните panicless up с тем же файлом.")
        print("Только локальные порты. События остаются в журнале. Запросы к моделям выключены.")
        return
    if result["kind"] == "down":
        print(
            "Остановлено. Текущие тома удалены."
            if result["purged"]
            else "Остановлено. Профили сохранены."
        )
        return
    for item in result["listeners"]:
        print(item["ingress"] + " · " + ("проверки прошли" if item["ok"] else "есть пробелы"))
        for key, label in (("gateway", "Вход"), ("observer", "Наблюдение")):
            if key in item["ports"]:
                print(f"  {label}  http://127.0.0.1:{item['ports'][key]}/")
        if item["ingress"] == "onion":
            print("  Локальный вход. Транспорт Tor здесь не проверяется.")
        for key, label in (
            ("gateway", "Прокси"),
            ("application", "Ответ приложения"),
            ("control", "Контроль WAF"),
            ("events", "Свежие события"),
            ("storage", "Хранилище"),
        ):
            ok = item[key]
            if ok is not None:
                print(f"  {'✓' if ok else '×'} {label}")
        if item["events"]:
            print(f"  Режим {item['mode']} · дополнительных правил {item['rules']}")
            print(
                {
                    "off": "  Обучение выключено",
                    "ready": "  Эталон готов",
                    "warming": "  Эталон ещё обучается",
                }[item["learning"]]
            )
            if "partial" in item:
                print(
                    f"  Получено запросов — {item['requests']}. Полных групп — {item['groups']}."
                    f" В текущей группе — {item['partial']}. Вне групп — {item['discarded']}."
                )
            if remaining := item.get("warmup_remaining"):
                print(f"  До эталона нужно групп — {remaining}. Исключено — {item['excluded']}.")
            if item.get("timing_only"):
                print("  " + timing_message(item.get("timing_signal")))
            if remaining := item.get("recovery_remaining"):
                print(f"  До закрытия тревоги нужно обычных групп подряд — {remaining}.")
    if not result["ok"]:
        print(
            "Проверьте Docker, сеть, путь готовности и свободное место. Повторите panicless doctor."
        )
    elif result["kind"] == "doctor":
        print("Общая панель доступна по команде panicless panel.")
    elif result["kind"] == "status":
        print("Для активной проверки приложения и правила WAF выполните panicless doctor.")


def output(result, as_json):
    if as_json:
        print(json.dumps(result, ensure_ascii=False), flush=True)
    else:
        print_result(result)
        sys.stdout.flush()


def main(args):
    try:
        if args.command == "panel":
            return panel.run(args)
        if args.command == "watch":
            return watch.run(args, output)
        result = execute(args)
    except SetupError as exc:
        result = dict(ok=False, kind=args.command, error=str(exc))
    except (ValueError, RecursionError):
        result = dict(
            ok=False, kind=args.command, error="Проверьте параметры, адрес сервиса, сеть и порты."
        )
    except (OSError, EOFError, sqlite3.Error, HTTPException):
        result = dict(
            ok=False,
            kind=args.command,
            error="Проверьте каталог, права, свободное место и доступность файлов.",
        )
    output(result, args.json)
    return result.get("gate", 0 if result["ok"] else 2)
