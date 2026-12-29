"""Local command line for a completed deployment."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from . import (
    advisor,
    catalog,
    console,
    dashboard,
    decisions,
    diagnostics,
    observe,
    recovery,
    runtime,
    updates,
)
from .controls import gate
from .history import import_batch
from .inputs import read_input, unique_json
from .output import export_once, publish, publish_pair
from .stack import cli as stack
from .workspace import Grant, database


def add_scope(command):
    command.add_argument("--state", required=True, type=Path, help="Локальная история")
    command.add_argument("--project", required=True, help="Идентификатор проекта")
    command.add_argument("--environment", required=True, help="Окружение")


def owner(args):
    # Local CLI requires write access to the private state directory.
    return Grant(role="owner", project=args.project, environment=args.environment)


def policy(args):
    with database(args.state, write=True) as db:
        actor = owner(args)
        if args.operation == "stage":
            return updates.propose(
                db,
                actor,
                package=args.package,
                signature=args.signature,
                public_key=args.public_key,
            )
        if args.operation == "rollback":
            return updates.revert(db, actor)
        return updates.decide(db, actor, args.approval, accept=args.operation == "approve")


def version() -> str:
    """Prefer the actual source tree over metadata from an unrelated environment."""
    import tomllib
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as installed

    name = "panicless-release-core"
    project = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if project.is_file() and not project.is_symlink():
        metadata = tomllib.loads(project.read_text(encoding="utf-8")).get("project", {})
        if metadata.get("name") == name:
            return metadata["version"]
    try:
        return installed(name)
    except PackageNotFoundError:
        return "unknown"


class Version(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        print(f"panicless {version()}")
        parser.exit()


def main() -> int:
    parser = argparse.ArgumentParser(prog="panicless")
    parser.add_argument("--version", action=Version, nargs=0, help="Версия программы")
    commands = parser.add_subparsers(required=True, dest="command")
    stack.register(commands)
    runtime.register(commands)
    commands.add_parser("feedback", help="Показать ссылки для обратной связи без отправки данных")
    tutorial = commands.add_parser("demo", help="Учебный MyShop без Docker и сети")
    tutorial.add_argument("--out", type=Path, required=True, help="Новый каталог для примеров")
    manifests = commands.add_parser("catalog", help="Встроенные пакеты и проверка манифеста")
    formats = manifests.add_mutually_exclusive_group()
    formats.add_argument("--show", choices=catalog.ENTRIES, help="Получить исходный JSON")
    formats.add_argument("--validate", type=Path, help="Проверить структуру локального пакета")
    schemas = commands.add_parser("schema", help="Схема входных данных в формате JSON Schema")
    schemas.add_argument("name", choices=catalog.SCHEMAS)
    for action, label in [
        ("backup", "Создать копию истории"),
        ("restore", "Восстановить в новую папку"),
    ]:
        transfer = commands.add_parser(action, help=label)
        transfer.add_argument("--state", required=True, type=Path)
        transfer.add_argument("--backup", required=True, type=Path)
    stream = commands.add_parser("observe", help="Обезличенные события JSONL через stdin")
    add_scope(stream)
    stream.add_argument("--ingress", required=True, choices=["web", "onion"])
    stream.add_argument("--deployment", help="Выпуск для одной сессии")
    stream.add_argument(
        "--follow", action="store_true", help="Продолжать с новым выпуском по меткам SDK"
    )
    stream.add_argument("--out", type=Path, required=True)
    stream.add_argument("--rollback", action="store_true")
    stream.add_argument("--review", type=int)
    stream.add_argument(
        "--reason", choices=["sale", "release", "exercise", "incident", "unresolved"]
    )
    view = commands.add_parser("dashboard", help="Сводка проектов в HTML и JSON")
    view.add_argument("--state", type=Path, required=True)
    view.add_argument("--out", type=Path, required=True)
    view.add_argument("--project")
    view.add_argument("--environment")
    view.add_argument("--all", action="store_true", help="Объединить все локальные окружения")
    server = commands.add_parser("serve", help="Локальная панель с правами по окружениям")
    server.add_argument("--state", type=Path, required=True)
    server.add_argument("--access", type=Path, required=True)
    server.add_argument("--port", type=int, default=18768)
    explain = commands.add_parser("explain", help="Объяснить последний выпуск по одному входу")
    add_scope(explain)
    explain.add_argument("--out", type=Path, required=True)
    explain.add_argument("--ingress", required=True, choices=["web", "onion"])
    explain.add_argument("--provider", type=Path, help="Доверенная конфигурация модели")
    explain.add_argument("--consent", help="Код из предварительного просмотра")
    diagnostic = commands.add_parser("diagnostics", help="Предпросмотр локальной диагностики")
    add_scope(diagnostic)
    diagnostic.add_argument("--out", type=Path, help="Новый локальный файл JSON")
    diagnostic.add_argument("--consent")
    review = commands.add_parser("review", help="Отметить решение по эпизоду")
    add_scope(review)
    review.add_argument("--episode", required=True, type=int)
    review.add_argument("--previous", default=0, type=int)
    review.add_argument("--decision", required=True, choices=decisions.LABELS)
    review.add_argument("--reason", required=True, choices=decisions.REASONS)
    review.add_argument("--ticket")
    review.add_argument("--review-days", type=int)
    policies = commands.add_parser("policy", help="Подписанные обновления и откат")
    operations = policies.add_subparsers(required=True, dest="operation")
    for action in ("stage", "rollback", "approve", "reject"):
        operation = operations.add_parser(action)
        add_scope(operation)
        if action == "stage":
            for name in ("package", "signature", "public-key"):
                operation.add_argument("--" + name, required=True, type=Path)
        elif action in ("approve", "reject"):
            operation.add_argument("--approval", required=True)
    command = commands.add_parser(
        "check", help="Сопоставить результаты с требованиями и обновить отчёт"
    )
    command.add_argument("--project", required=True, type=Path, help="Каталог с project.json")
    command.add_argument(
        "--package",
        type=Path,
        default=catalog.bundled("export-access"),
        help="Доверенный пакет JSON. По умолчанию встроенный export-access",
    )
    command.add_argument("--release", required=True, type=Path, help="Каталог с release.json")
    command.add_argument("--state", required=True, type=Path, help="Каталог истории SQLite")
    command.add_argument(
        "--out", required=True, type=Path, help="Каталог для report.json и report.html"
    )
    command.add_argument(
        "--format",
        choices=("json", "dotenv"),
        default="json",
        help="stdout для локального отчёта или одно поле PANICLESS_STATUS для CI",
    )
    command.add_argument(
        "--gate",
        action="store_true",
        help="Вернуть 1 при нарушении, 2 при неполном наборе проверок",
    )
    args = parser.parse_args()
    try:
        if args.command == "feedback":
            print(f"Panicless {version()} · Данные не отправляются.")
            print("Вопрос, идея или ошибка · публично")
            print("https://github.com/Skyp0wer/Panicless/issues/new/choose")
            print("Возможная уязвимость · приватно")
            print("https://github.com/Skyp0wer/Panicless/security/advisories/new")
            print("Не прикладывайте токены, адреса onion, заказы, профили и журналы.")
            return 0
        if args.command == "upgrade":
            return runtime.main(args)
        if args.command in stack.ACTIONS:
            return stack.main(args)
        if args.command == "demo":
            from .demo import create

            create(args.out)
            print(f"Учебные отчёты · {args.out / 'index.html'}")
            return 0
        if args.command == "catalog":
            if args.show:
                _, raw = catalog.inspect(catalog.bundled(args.show), name=args.show)
                sys.stdout.buffer.write(raw)
            else:
                manifest = catalog.inspect(args.validate)[0] if args.validate else catalog.listing()
                print(json.dumps(manifest, ensure_ascii=False, indent=2))
            return 0
        if args.command == "schema":
            print(json.dumps(catalog.schema(args.name), ensure_ascii=False, indent=2))
            return 0
        if args.command in ("backup", "restore"):
            count = (
                recovery.backup(args.state, args.backup)
                if args.command == "backup"
                else recovery.recover(args.backup, args.state)
            )
            print(f"Проверено файлов {count}")
            return 0
        if args.command == "observe":
            if args.follow:
                if args.review is not None or args.reason or args.rollback:
                    raise ValueError("Cannot review while following")
                return observe.follow(
                    args.state,
                    owner(args),
                    args.ingress,
                    args.deployment,
                    args.out,
                    observe.lines(sys.stdin.fileno(), observe.FOLLOW_LIMIT),
                )
            if not args.deployment:
                raise ValueError("Expected a deployment")
            return observe.consume(
                args.state,
                owner(args),
                args.ingress,
                args.deployment,
                args.out,
                observe.lines(sys.stdin.fileno()),
                review=args.review,
                reason=args.reason,
                rollback=args.rollback,
            )
        if args.command == "dashboard":
            if args.all and (args.project or args.environment):
                raise ValueError("Choose one scope or all")
            grants = (
                None
                if args.all
                else [Grant(role="viewer", project=args.project, environment=args.environment)]
            )
            count = dashboard.export(args.state, args.out, grants)
            print(f"Окружений {count} · index.html и index.json")
            return 0
        if args.command == "serve":
            console.serve(args.state, args.access, args.port)
            return 0
        if args.command == "explain":
            provider = (
                advisor.Provider.model_validate(unique_json(read_input(args.provider)))
                if args.provider
                else None
            )
            details = advisor.explain(args.state, owner(args), args.ingress, provider, args.consent)
            sys.stdout.write(
                publish_pair(args.out, "explanation", details, advisor.render(details))
            )
            return 0
        if args.command == "diagnostics":
            data, receipt = diagnostics.preview(args.state, owner(args))
            if args.consent or args.out:
                if args.consent != receipt or not args.out:
                    raise ValueError("Review diagnostic first")
                export_once(args.out, data)
            else:
                print(json.dumps({"preview": data, "approval": receipt}, indent=2))
            return 0
        if args.command == "review":
            with database(args.state, write=True) as db:
                payload = {k: getattr(args, k) for k in decisions.Annotation.model_fields}
                saved = decisions.annotate(db, owner(args), decisions.Annotation(**payload))
            print(json.dumps(saved))
            return 0
        if args.command == "policy":
            print(json.dumps(policy(args), indent=2, ensure_ascii=False))
            return 0
        args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
        project = args.project / "project.json" if args.project.is_dir() else args.project
        result = import_batch(
            project=project, package=args.package, release=args.release, state=args.state
        )
        text = publish(args.out, result.report)
        if args.format == "dotenv":
            status = ("passed", "violation", "incomplete")[gate(result.report)]
            print("PANICLESS_STATUS=" + (status if result.current_input else "stale"))
        else:
            sys.stdout.write(text)
    except ValueError:
        print("Проверьте входные файлы, привязку тестов и идентификаторы.", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error):
        print("Ошибка чтения файлов или сохранения результата.", file=sys.stderr)
        return 3
    if args.gate and not result.current_input:
        print("Получены данные предыдущего выпуска. Проверьте текущий выпуск.", file=sys.stderr)
        return 2
    return gate(result.report) if args.gate else 0


if __name__ == "__main__":
    sys.exit(main())
