"""Versioned, owner-authored input. Never accept Compose fragments or shell commands."""

import fcntl
import json
import os
import re
import stat
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import Field, model_validator

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..models import Record
from .routes import Bindings, PathSpec, reserved

type Ingress = Literal["web", "onion"]
type Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")]
type Port = Annotated[int, Field(ge=0, le=65535)]
SERVICE = re.compile(r"http://([a-z][a-z0-9_-]{0,62}|host\.docker\.internal):([1-9][0-9]{0,4})")
RESERVED = {"localhost", "localhost6", "metadata", "gateway", "monitor"}


class SetupError(Exception):
    """Fixed, localized descriptions. Do not copy Docker output or input values."""


class Listener(Record):
    port: Port = 0
    panel_port: Port = 0


class Origin(Record):
    example: Literal["myshop"] | None = None
    upstream: str = Field(max_length=100)
    network: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
    health: PathSpec = "/health"

    @model_validator(mode="after")
    def check_origin(self) -> Self:
        match = SERVICE.fullmatch(self.upstream)
        if (
            not match
            or int(match[2]) > 65535
            or match[1] in RESERVED
            or self.health == "/"
            or reserved(self.health)
        ):
            raise ValueError("Expected an owned Docker service and health path")
        if self.example:
            if self.network or self.upstream != "http://app:8000" or self.health != "/health":
                raise ValueError("Example binding is fixed")
        elif match[1] == "host.docker.internal":
            if self.network is not None:
                raise ValueError("Host and Docker network are separate choices")
        elif not self.network or self.network in ("bridge", "host", "none", "ingress"):
            raise ValueError("Specify the existing, dedicated application network")
        return self


class Installation(Record):
    schema_version: Literal[1] = 1
    instance: str = Field(pattern=r"^[0-9a-f]{32}$")
    project: Name
    environment: Name = "local"
    bindings: Bindings = Field(default_factory=Bindings)
    application: Origin
    listeners: dict[Ingress, Listener] = Field(min_length=1, max_length=2)

    @model_validator(mode="after")
    def unique_ports(self) -> Self:
        if self.application.example and self.bindings != Bindings():
            raise ValueError("The bundled app owns its bindings")
        if any(route.path == self.application.health for route in self.bindings.routes):
            raise ValueError("A health signal is not a business action")
        bound = [v for i in self.listeners.values() for v in (i.port, i.panel_port) if v]
        if len(set(bound)) != len(bound) or any(v < 1024 for v in bound):
            raise ValueError("Ports must be unique, unprivileged or automatic")
        return self

    def scope(self, ingress: Ingress) -> str:
        data = [
            self.instance,
            self.project,
            self.environment,
            self.application.model_dump(),
            ingress,
        ]
        if self.bindings != Bindings():
            data.append(self.bindings.model_dump())
        return "edge." + ingress + "." + fingerprint(data)


def fingerprint(value) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def encode(value) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def save_file(path: Path, data: bytes, *, create=False):
    """Publish one bounded private file. Never follow a symlink or clobber on init."""
    if present(path) and not stat.S_ISREG(path.lstat().st_mode):
        raise SetupError("Ожидается обычный файл в личном каталоге.")
    with NamedTemporaryFile(dir=path.parent, delete_on_close=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp.close()
        if create:
            os.link(tmp.name, path)
        else:
            os.replace(tmp.name, path)


def private_dir(path: Path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o077 or s.st_uid != os.geteuid():
        raise SetupError("Для состояния нужен собственный каталог с правами 0700.")
    return path


def config_path(path: Path) -> Path:
    return path.parent.resolve(strict=True) / path.name


def load(path: Path) -> Installation:
    if not present(path):
        raise SetupError("Настройки не найдены. Выполните panicless init в этом каталоге.")
    try:
        return Installation.model_validate(unique_json(read_input(path, CONFIG_LIMIT)))
    except ValueError as exc:
        raise SetupError("Проверьте версию и поля JSON, имя сервиса, сеть, путь и порты.") from exc


def project_name(path: Path, config: Installation):
    key = fingerprint([str(path), config.instance])
    return f"panicless-{key[:20]}"


class Site:
    def __init__(self, path: Path):
        self.path = config_path(path)
        self.config = load(self.path)
        self.project = project_name(self.path, self.config)
        self.data = self.path.parent / ("." + self.project)

    @contextmanager
    def lock(self):
        private_dir(self.data)
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(self.data / "lock", flags, 0o600), "r+b") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise SetupError("Некорректная блокировка каталога.")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise SetupError("Для этой установки уже выполняется операция.") from exc
            if load(self.path) != self.config:
                raise SetupError("Настройки изменились. Повторите команду.")
            yield


def initialize(
    path: Path,
    *,
    project: str,
    environment: str,
    origin: Origin,
    listeners: dict,
    bindings: Bindings | None = None,
):
    path = config_path(path)
    if present(path):
        raise SetupError("Файл уже существует. Проверьте его командой panicless doctor.")
    config = Installation(
        project=project,
        environment=environment,
        instance=uuid4().hex,
        application=origin,
        bindings=bindings or Bindings(),
        listeners=listeners,
    )
    save_file(path, encode(config.model_dump()), create=True)
    return config
