"""Local-only engine. Compose reads a generated specification from stdin."""

import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from .bundle import Context, contexts, tag
from .compose import Deployment, image_name
from .settings import SetupError, Site, encode, save_file


class Engine:
    def __init__(self, site: Site):
        self.site = site
        self.env = {
            k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "PANICLESS_"))
        }
        self.env["COMPOSE_DISABLE_ENV_FILE"] = "1"
        self.env["COMPOSE_ANSI"] = "never"
        self.env["COMPOSE_PROGRESS"] = "plain"
        self.env["COMPOSE_PARALLEL_LIMIT"] = "3"

    def run(self, *args: str, data: bytes | None = None, timeout=30, optional=False) -> str:
        try:
            proc = subprocess.run(
                ["docker", *args],
                input=data,
                stdin=None if data is not None else subprocess.DEVNULL,
                env=self.env,
                cwd=self.site.data,
                capture_output=True,
                timeout=timeout,
            )
        except FileNotFoundError as e:
            raise SetupError("Установите Docker с Compose и проверьте PATH.") from e
        except subprocess.TimeoutExpired as e:
            raise SetupError("Docker не ответил вовремя. Проверьте состояние через doctor.") from e
        if proc.returncode:
            if optional:
                if args[:2] == ("image", "inspect") and not any(
                    reason in proc.stderr.lower()
                    for reason in (b"no such image", b"no such object")
                ):
                    raise SetupError("Не удалось прочитать локальный кэш образов Docker.")
                return ""
            if args[0] == "version":
                raise SetupError("Запустите локальный Docker и проверьте доступ к нему.")
            if args[:2] == ("compose", "version"):
                raise SetupError("Установите Docker Compose версии 2.20 или новее.")
            if args[0] == "build":
                raise SetupError(
                    "Образ не собран. Проверьте доступ к базовым образам и зависимостям."
                )
            if b"address pools have been fully subnetted" in proc.stderr:
                raise SetupError(
                    "В Docker не хватает подсетей. Нужно по одной на вход и одна для наблюдения."
                )
            if (
                b"port is already allocated" in proc.stderr
                or b"address already in use" in proc.stderr
            ):
                raise SetupError("Порт уже занят. Измените порт в настройках или укажите 0.")
            if args[0] == "compose" and "up" in args:
                raise SetupError(
                    "Сервисы не готовы. Проверьте порт, сеть и путь здоровья приложения."
                )
            raise SetupError("Проверьте локальный Docker, Compose и доступ к контейнерам.")
        return proc.stdout.decode().strip()

    def connect(self):
        target = self.env.get("DOCKER_HOST")
        if target and not target.startswith("unix:///"):
            raise SetupError("Нужен локальный контекст Docker с Unix-сокетом.")
        endpoint = self.run("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
        if not endpoint.startswith("unix:///"):
            raise SetupError("Удалённый Docker не поддерживается.")
        server = self.run("version", "--format", "{{.Server.Version}}")
        version = self.run("compose", "version", "--short")
        parsed = re.match(r"^v?(\d+)\.(\d+)", version)
        if not parsed or tuple(map(int, parsed.groups())) < (2, 20):
            raise SetupError("Нужен Docker Compose версии 2.20 или новее.")
        return server, version

    @staticmethod
    def version(value: str) -> str:
        # Docker Desktop and vendor suffixes do not belong in diagnostics.
        match = re.fullmatch(r"v?([0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?)(?:[-+~][^\s]+)?", value)
        if not match:
            raise SetupError("Не удалось определить версии Docker и Compose.")
        return match[1]

    def invoke(self, deployment: Deployment, *args: str, timeout=45, optional=False):
        return self.run(
            "compose",
            "--project-name",
            self.site.project,
            "--env-file",
            "/dev/null",
            "-f",
            "-",
            *args,
            data=encode(deployment.spec(self.site)),
            timeout=timeout,
            optional=optional,
        )

    def label(self, image: str, *, optional=False) -> tuple[str, str]:
        result = self.run(
            "image",
            "inspect",
            "--format",
            '{{.Id}} {{index .Config.Labels "io.panicless.context"}}',
            image,
            optional=optional,
        )
        if not result and optional:
            return "", ""
        m = re.fullmatch(r"sha256:([a-f0-9]{64}) ([a-f0-9]{64})", result)
        if not m:
            raise SetupError("Не удалось подтвердить принадлежность локального образа.")
        return m[1], m[2]

    def cached(self, key: str, context: Context) -> tuple[str, str]:
        signature = tag(context)
        image = image_name(key, signature)
        existing, actual = self.label(image, optional=True)
        if existing and actual != signature:
            raise SetupError("Метка образа не совпала. Проверьте кэш Docker.")
        return signature, existing

    def build(self, key: str, context: Context, *, offline=False) -> tuple[str, str]:
        signature, existing = self.cached(key, context)
        if not existing:
            image = image_name(key, signature)
            if offline:
                raise SetupError("Нет готового локального образа. Выполните up при наличии сети.")
            with TemporaryDirectory(dir=self.site.data) as directory:
                temp = Path(directory)
                for name, body in context.items():
                    path = temp / name
                    if not path.resolve().is_relative_to(temp):
                        raise ValueError("Invalid asset")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(body)
                self.run(
                    "build",
                    "--pull=false",
                    "--label",
                    f"io.panicless.context={signature}",
                    "--tag",
                    image,
                    directory,
                    timeout=600,
                )
            existing, actual = self.label(image)
            if actual != signature:
                raise SetupError("Не удалось подтвердить результат сборки.")
        return signature, existing

    def check_network(self):
        network = self.site.config.application.network
        if (
            network
            and self.run("network", "inspect", "--format", "{{.Name}}", network, optional=True)
            != network
        ):
            raise SetupError("Сеть приложения не найдена. Подключите выделенную сеть Docker.")

    def prepare(self, *, offline=False) -> Deployment:
        self.check_network()
        builds = {}
        images = {}
        for name, context in contexts(self.site.config).items():
            builds[name], images[name] = self.build(name, context, offline=offline)
        previous = receipt(self.site)
        consistent = (
            previous
            and previous.config.listeners.keys() == self.site.config.listeners.keys()
            and all(
                previous.config.scope(i) == self.site.config.scope(i)
                for i in self.site.config.listeners
            )
        )
        return Deployment(
            config=self.site.config,
            builds=builds,
            images=images,
            policies=previous.policies if consistent else {},
            cycle=previous.cycle if consistent else None,
        )

    def purge_profiles(self):
        # Only the installation's own, detached older named volumes.
        labels = (
            "label=com.docker.compose.project=" + self.site.project,
            "label=io.panicless.instance=" + self.site.config.instance,
        )
        names = self.run(
            "volume",
            "ls",
            "--filter",
            labels[0],
            "--filter",
            labels[1],
            "--filter",
            "dangling=true",
            "--format",
            "{{.Name}}",
        ).splitlines()
        for name in names:
            if re.fullmatch(re.escape(self.site.project) + r"_profile-[a-f0-9]{20}", name):
                self.run("volume", "rm", name)

    def ports(self, deployment: Deployment, ingress: str):
        settings = deployment.spec(self.site)["services"]
        ports = {}
        for key, inside in (("gateway", 8080), ("observer", 8090)):
            service = key + "-" + ingress
            if service not in settings:
                raise ValueError("Unknown listener")
            ident = self.invoke(deployment, "ps", "--quiet", service, optional=True)
            if not re.fullmatch(r"[a-f0-9]{64}", ident):
                continue
            # Verify image, owner, settings and loopback binding BEFORE contacting a port.
            template = (
                '{{.Image}} {{index .Config.Labels "com.docker.compose.project"}} '
                '{{index .Config.Labels "io.panicless.settings"}} '
                "{{json .NetworkSettings.Ports}}"
            )
            info = self.run(
                "inspect", "--type", "container", "--format", template, ident, optional=True
            )
            expected = (
                f"sha256:{deployment.images[key]} {self.site.project} "
                + settings[service]["labels"]["io.panicless.settings"]
                + " "
            )
            if not info.startswith(expected):
                continue
            bindings = unique_json(info[len(expected) :])
            if not isinstance(bindings, dict):
                continue
            exposed = bindings.get(f"{inside}/tcp")
            if not exposed or len(exposed) != 1 or exposed[0].get("HostIp") != "127.0.0.1":
                continue
            if any(v for k, v in bindings.items() if k != f"{inside}/tcp"):
                continue
            value = int(exposed[0]["HostPort"])
            if 1024 <= value <= 65535:
                ports[key] = value
        return ports


def receipt(site: Site, name: str = "running") -> Deployment | None:
    path = site.data / (name + ".json")
    if not present(path):
        return None
    d = Deployment.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))
    if d.config.instance != site.config.instance:
        raise SetupError("Чужая конфигурация установки.")
    return d


def verify_images(engine: Engine, deployment: Deployment):
    for key, signature in deployment.builds.items():
        if engine.label(image_name(key, signature)) != (deployment.images[key], signature):
            raise SetupError("Версия образа изменилась.")


def activate(engine: Engine, deployment: Deployment):
    site = engine.site
    path = site.data / "running.json"
    previous = receipt(site)
    verify_images(engine, deployment)
    save_file(path, encode(deployment.model_dump()))
    try:
        engine.invoke(
            deployment,
            "up",
            "--wait",
            "--wait-timeout",
            "75",
            "--no-build",
            "--pull",
            "never",
            "--remove-orphans",
            timeout=120,
        )
    except (OSError, SetupError):
        if previous is None:
            engine.invoke(deployment, "down", timeout=100, optional=True)
        elif previous != deployment:
            save_file(path, encode(previous.model_dump()))
            engine.invoke(
                previous,
                "up",
                "--wait",
                "--wait-timeout",
                "75",
                "--no-build",
                "--pull",
                "never",
                "--remove-orphans",
                timeout=120,
            )
        raise
    if previous is not None and previous != deployment:
        save_file(site.data / "previous.json", encode(previous.model_dump()))
