"""Read-only checks before installation. No project resources or probe traffic."""

from pathlib import Path
from tempfile import TemporaryDirectory

from ..inputs import present
from .bundle import contexts
from .engine import Engine
from .settings import Listener, Origin, Site, encode, initialize, load, save_file


def inspect(path: Path | None, *, offline=False):
    default = Path("panicless.json")
    if path is None and present(default):
        path = default
    with TemporaryDirectory(prefix="panicless-check-") as directory:
        temp = Path(directory) / default
        if path is None:
            initialize(
                temp,
                project="myshop",
                environment="local",
                origin=Origin(upstream="http://app:8000", example="myshop"),
                listeners={"web": Listener()},
            )
        else:
            save_file(temp, encode(load(path).model_dump()), create=True)
        site = Site(temp)
        with site.lock():
            engine = Engine(site)
            server, compose = map(engine.version, engine.connect(allow_legacy=True))
            engine.check_network()
            missing = [
                name
                for name, context in contexts(site.config).items()
                if not engine.cached(name, context)[1]
            ]
    supported = Engine.local_ports(server)
    return dict(
        kind="preflight",
        ok=supported and not (offline and missing),
        source="settings" if path is not None else "demo",
        ingress=list(site.config.listeners),
        docker=server,
        compose=compose,
        upgrade_docker=not supported,
        offline=offline,
        missing=missing,
        offline_ready=supported and not missing,
        protection_checked=False,
    )


def display(result):
    print("Учебный MyShop" if result["source"] == "demo" else "Настройки установки прочитаны")
    print(f"Docker {result['docker']} · Compose {result['compose']}")
    if result["upgrade_docker"]:
        print(
            "Обновите Docker до 28+ перед запуском. Старые версии не гарантируют изоляцию портов."
        )
        return
    if result["missing"]:
        images = {
            "gateway": "прокси",
            "observer": "наблюдатель",
            "app": "магазин",
            "relay": "постоянный вход",
        }
        print("Потребуется сборка · " + ", ".join(images[x] for x in result["missing"]))
        print("Для первой сборки запустите panicless up при наличии сети.")
    else:
        print("Все образы этой версии есть локально. Можно использовать panicless up --offline.")
    if result["source"] == "demo":
        print("Сначала создайте настройки командой panicless init --example myshop --yes.")
    print("Защита ещё не проверена. После запуска выполните panicless doctor.")
