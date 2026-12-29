"""Local-only engine. Compose reads a generated specification from stdin."""

import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from .bundle import CRS, Context, contexts, tag
from .compose import OWNER_CLIENT, Deployment, image_name
from .settings import SetupError, Site, encode, save_file


def _loopback_port(raw: str, inside: int, requested: int) -> int | None:
    try:
        bindings = unique_json(raw)
    except ValueError:
        return None
    if not isinstance(bindings, dict):
        return None
    exposed = bindings.pop(f"{inside}/tcp", None)
    if any(v not in (None, []) for v in bindings.values()):
        return None
    if not isinstance(exposed, list) or len(exposed) != 1:
        return None
    rule = exposed[0]
    if not isinstance(rule, dict) or rule.get("HostIp") != "127.0.0.1":
        return None
    value = rule.get("HostPort")
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{3,4}", value):
        return None
    port = int(value)
    return port if 1024 <= port <= 65535 and requested in (0, port) else None


class IngressBusy(SetupError):
    """The old gateway is serving a connection beyond the drain deadline."""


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

    def connect(self, *, allow_legacy=False):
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
        if not allow_legacy and not self.local_ports(server):
            raise SetupError("Для локальных портов нужен Docker Engine 28+. Обновите Docker.")
        return server, version

    @classmethod
    def local_ports(cls, server: str) -> bool:
        """Engine 28 fixed the loopback publication boundary on bridge networks."""
        return int(cls.version(server).split(".")[0]) >= 28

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
                    if (
                        Path(name).is_absolute()
                        or ".." in Path(name).parts
                        or path.resolve() != path
                    ):
                        raise ValueError("Invalid asset")
                    # Docker COPY preserves host modes, but services run as other UIDs.
                    # Only distribution assets inside this private staging tree are normalized.
                    directory_path = temp
                    for part in Path(name).parts[:-1]:
                        directory_path /= part
                        directory_path.mkdir(exist_ok=True)
                        directory_path.chmod(0o755)
                    path.write_bytes(body)
                    path.chmod(0o644)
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

    def prepare(self, *, offline=False, keep_example=False) -> Deployment:
        self.check_network()
        builds = {}
        images = {}
        previous = receipt(self.site)
        for name, context in contexts(self.site.config).items():
            # Live MyShop holds orders and sessions in memory. An online update may
            # cache the next app for a cold start, but cannot select it here.
            if keep_example and name == "app" and previous and previous.config.application.example:
                if not offline:
                    self.build(name, context, offline=False)
                builds[name], images[name] = previous.builds[name], previous.images[name]
            else:
                builds[name], images[name] = self.build(name, context, offline=offline)
        consistent = (
            previous
            and previous.config.listeners.keys() == self.site.config.listeners.keys()
            and all(
                previous.config.scope(i) == self.site.config.scope(i)
                for i in self.site.config.listeners
            )
        )
        alternates = []
        if previous and previous.routed and "relay" in images:
            alternates = sorted(set(previous.alternates) & set(self.site.config.listeners))
            if (
                keep_example
                and previous.config == self.site.config
                and previous.images["relay"] == images["relay"]
                and (
                    previous.images["gateway"] != images["gateway"]
                    or previous.builds["gateway"] != builds["gateway"]
                )
            ):
                alternates = previous.rotated(self.site.config.listeners)
        return Deployment(
            config=self.site.config,
            crs=CRS,
            alternates=alternates,
            builds=builds,
            images=images,
            policies=previous.policies if consistent else {},
            cycle=previous.cycle if consistent else None,
        )

    def confirm_down(self, deployment: Deployment):
        # The owner's requested state may have been saved before Compose finished.
        if self.invoke(deployment, "ps", "--all", "--quiet"):
            raise SetupError("Остановка не подтверждена. Повторите panicless down.")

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
            if re.fullmatch(
                re.escape(self.site.project) + r"_(?:profile-[a-f0-9]{20}|slot-[ab]-(?:web|onion))",
                name,
            ):
                self.run("volume", "rm", name)

    def owned(self, deployment: Deployment, key: str, ingress: str, *, exited=False):
        if exited and not (key == "gateway" and deployment.routed):
            raise ValueError("Only a stopped private gateway can be checked")
        settings = deployment.spec(self.site)["services"]
        service = deployment.gateway(ingress) if key == "gateway" else key + "-" + ingress
        if service not in settings:
            raise ValueError("Unknown listener")
        extra = ["--all"] if exited else []
        ident = self.invoke(deployment, "ps", *extra, "--quiet", service, optional=True)
        if not re.fullmatch(r"[a-f0-9]{64}", ident):
            return None
        # Verify image, owner, settings and loopback binding BEFORE contacting a port.
        template = (
            '{{.Image}} {{index .Config.Labels "com.docker.compose.project"}} '
            '{{index .Config.Labels "com.docker.compose.service"}} '
            '{{index .Config.Labels "io.panicless.ingress"}} '
            '{{index .Config.Labels "io.panicless.settings"}} '
            + (
                "{{.State.Status}} {{json .HostConfig.PortBindings}}"
                if exited
                else "{{json .NetworkSettings.Ports}}"
            )
        )
        info = self.run(
            "inspect", "--type", "container", "--format", template, ident, optional=True
        )
        expected = (
            f"sha256:{deployment.images[key]} {self.site.project} {service} {ingress} "
            + settings[service]["labels"]["io.panicless.settings"]
            + " "
        )
        if not info.startswith(expected):
            return None
        raw = info[len(expected) :]
        if exited:
            # A missing inspection, a running worker, or a stale service name is
            # never permission to bypass state transfer during recovery.
            return (ident, None) if raw == "exited {}" else None
        if key == "gateway" and deployment.routed:
            try:
                ports = unique_json(raw)
            except ValueError:
                return None
            if isinstance(ports, dict) and all(v in (None, []) for v in ports.values()):
                return ident, None
            return None
        listener = deployment.config.listeners[ingress]
        inside, requested = (
            (8090, listener.panel_port) if key == "observer" else (8080, listener.port)
        )
        value = _loopback_port(raw, inside, requested)
        return (ident, value) if value is not None else None

    def relay(self, deployment: Deployment, ingress: str, *args: str):
        owned = self.owned(deployment, "relay", ingress)
        if not owned:
            raise SetupError("Не удалось подтвердить постоянный вход.")
        # Select the gateway pin from the verified target, including on rollback.
        if args and args[0] in ("probe", "move", "policy", "attach", "rescue"):
            args = (*args, deployment.crs)
        reply = self._control(owned[0], *args)
        if args and args[0] in ("move", "policy") and reply == "busy":
            raise IngressBusy(f"Вход {ingress} всё ещё занят.")
        return reply

    def _control(self, ident, *args):
        return self.run("exec", ident, *OWNER_CLIENT, *args, timeout=25)

    def ports(self, deployment: Deployment, ingress: str):
        ports = {}
        if result := self.owned(deployment, "observer", ingress):
            ports["observer"] = result[1]
        if edge := self.owned(deployment, "gateway", ingress):
            if deployment.routed:
                binding = self.owned(deployment, "relay", ingress)
                if binding and self._control(binding[0], "current") == deployment.lane(ingress):
                    ports["gateway"] = binding[1]
            else:
                ports["gateway"] = edge[1]
        return ports

    def attach(self, deployment):
        if not deployment.routed:
            return
        for ingress in sorted(deployment.config.listeners):
            if not self.owned(deployment, "gateway", ingress) or (
                self.relay(deployment, ingress, "attach", deployment.lane(ingress)) != "ok"
            ):
                raise SetupError("Не удалось связать проверенный шлюз и вход.")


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
        engine.attach(deployment)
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
            engine.attach(previous)
        raise
    if previous is not None and previous != deployment:
        save_file(site.data / "previous.json", encode(previous.model_dump()))
