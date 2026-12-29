"""A disposable copy of the complete acceptance lab, including its image tags.

Only the bundled Compose files are rendered. No arbitrary host, path, port or
existing Compose project can be selected in isolated mode.
"""

import argparse
import os
import re
import subprocess
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from panicless.inputs import read_input, unique_json
from panicless.stack.engine import Engine
from panicless.stack.settings import SetupError, encode, save_file

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PERMANENT = "panicless-myshop"
PROJECT = re.compile(r"panicless-(?:onion|defense|stream)-[0-9a-f]{12}")
LAB_ERRORS = (OSError, ValueError, KeyError, subprocess.SubprocessError)
LIVE = ContextVar("panicless-acceptance", default=None)
FORMATS = {
    ("compose.yaml",): {"shop", "lab", "observer", "waf"},
    ("defense/compose.yaml",): {"shop", "waf"},
    ("traffic/compose.yaml",): {"shop", "waf", "observer", "measure"},
    ("traffic/compose.yaml", "traffic/off.yaml"): {"shop", "waf", "observer", "measure"},
    ("onion/compose.yaml",): {"waf", "transport"},
    ("onion/compose.yaml", "onion/traffic.yaml"): {"waf", "transport", "observer"},
}
IMAGES = {
    "panicless-myshop:local": "shop",
    "panicless-myshop-waf:local": "waf",
    "panicless-myshop-observer:local": "observer",
    "panicless-bench:local": "measure",
    "panicless-myshop-onion:local": "transport",
}
BINDINGS = {"waf": (8080, 18765), "observer": (8090, 18766)}
LABEL = "io.panicless.acceptance"
FIXTURES = {
    "check_shop.py",
    "defense/cases.py",
    "defense/commerce.py",
    "defense/trace.conf.template",
    "defense/workload.py",
    "traffic/journey.py",
    "traffic/safety.py",
    "traffic/traffic.conf.template",
    "onion/stream_check.py",
}


class CommandFailed(OSError):
    """The local process exited unsuccessfully. Never include captured output."""


def environment():
    return LIVE.get().env if LIVE.get() else None


def command(project, files):
    if LIVE.get():
        return LIVE.get().command(project, files)
    return ["docker", "compose", "-p", project, *files]


def port(service, actual):
    """Keep the original hard binding in legacy mode. Trust only the new lab's own mapping."""
    expected = LIVE.get().ports.get(service) if LIVE.get() else BINDINGS[service][1]
    if not expected or actual != f"127.0.0.1:{expected}":
        raise ValueError("Unexpected local binding")
    return expected


def run(argv, *, timeout=120, required=True):
    proc = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        cwd=HERE,
        env=environment(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if required and proc.returncode:
        raise CommandFailed("Local acceptance command failed")
    return proc


class Lab:
    def __init__(self, path, *, transport_only=False):
        self.path = path
        self.project = "panicless-qa-" + uuid4().hex[:16]
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("COMPOSE_", "PANICLESS_", "MYSHOP_"))
        }
        self.env["COMPOSE_DISABLE_ENV_FILE"] = "1"
        self.env["COMPOSE_PARALLEL_LIMIT"] = "3"
        self.ports = {}
        self.files = {}
        self.built = set()
        self.transport_only = transport_only

    def tag(self, role):
        return self.project + ":" + role

    def fixture(self, item):
        """Mount a private copy readable by the container UID even under umask 077."""
        source = Path(item["source"])
        path = source.resolve(strict=True)
        if (
            not item.get("read_only")
            or path != source
            or path.relative_to(HERE).as_posix() not in FIXTURES
        ):
            raise ValueError("Unexpected test mount")
        dest = self.path / ("fixture-" + uuid4().hex)
        save_file(dest, read_input(path), create=True)
        dest.chmod(0o444)
        return str(dest)

    def render(self, project, files):
        if project != self.project and not PROJECT.fullmatch(project):
            raise ValueError("Unrecognised lab")
        if len(files) not in (2, 4) or any(x != "-f" for x in files[::2]):
            raise ValueError("Missing Compose files")
        names = tuple(str(Path(x).resolve(strict=True).relative_to(HERE)) for x in files[1::2])
        if names not in FORMATS or (names == ("compose.yaml",)) != (project == self.project):
            raise ValueError("Invalid manifest")
        config = unique_json(
            run(
                [
                    "docker",
                    "compose",
                    "-p",
                    project,
                    "--env-file",
                    "/dev/null",
                    "--profile",
                    "*",
                    *files,
                    "config",
                    "--format",
                    "json",
                ]
            ).stdout
        )
        if config["name"] != project or set(config["services"]) != FORMATS[names]:
            raise ValueError("Unexpected Compose identity")
        for group in ("networks", "volumes"):
            for name, spec in config.get(group, {}).items():
                if spec.get("external") or spec["name"] != project + "_" + name:
                    raise ValueError("Foreign Docker resource")
        for service, row in config["services"].items():
            role = IMAGES[row["image"]]
            if role != ("shop" if service == "lab" else service) or row.get("container_name"):
                raise ValueError("Unexpected service")
            expected = (
                None
                if project == self.project and service != "lab"
                else "none"
                if service in ("shop", "lab")
                or (service == "waf" and names[0].startswith("onion/"))
                else "service:waf"
                if names[0].startswith("onion/")
                else "service:shop"
            )
            if row.get("network_mode") != expected or row.get("privileged"):
                raise ValueError("Unexpected network or privilege")
            row["image"] = self.tag(role)
            if build := row.get("build"):
                if not Path(build["context"]).resolve().is_relative_to(ROOT):
                    raise ValueError("Unexpected build context")
                build["labels"] = {LABEL: self.project}
                if role == "transport":
                    build["args"] = {"MYSHOP_IMAGE": self.tag("shop")}
            for item in row.get("volumes", []):
                if item["type"] not in ("bind", "volume") or (
                    item["type"] == "volume" and item["source"] not in config.get("volumes", {})
                ):
                    raise ValueError("Unexpected mount type or volume")
                if item["type"] == "bind":
                    item["source"] = self.fixture(item)
            if project == self.project and service in BINDINGS:
                internal, original = BINDINGS[service]
                (binding,) = row["ports"]
                if (binding.get("host_ip"), binding.get("target"), binding.pop("published")) != (
                    "127.0.0.1",
                    internal,
                    str(original),
                ):
                    raise ValueError("Changed source port")
            elif row.get("ports"):
                raise ValueError("Unexpected port mapping")
        return config

    def command(self, project, files):
        if project == PERMANENT:
            project = self.project
        key = project, tuple(files)
        if key not in self.files:
            config = self.render(project, files)
            path = self.path / (str(len(self.files)) + ".json")
            save_file(path, encode(config), create=True)
            self.files[key] = str(path)
        return [
            "docker",
            "compose",
            "-p",
            project,
            "--env-file",
            "/dev/null",
            "-f",
            self.files[key],
        ]

    def main(self, *args, **kw):
        base = self.command(self.project, ["-f", str(HERE / "compose.yaml")])
        return run([*base, *args], **kw)

    def start(self, *, tor, measure):
        transport_only = self.transport_only
        if transport_only and (not tor or measure):
            raise ValueError("Only a dedicated Tor client may skip the main lab")
        endpoint = self.env.get("DOCKER_HOST", "unix:///")
        if not endpoint.startswith("unix:///") or not run(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
        ).stdout.strip().startswith("unix:///"):
            raise ValueError("Local Docker only")
        roles = {"shop"} if transport_only else {"shop", "observer", "waf"}
        if tor:
            roles.add("transport")
        if measure:
            roles.add("measure")
        for name in sorted(roles):
            if run(["docker", "image", "inspect", self.tag(name)], required=False).returncode == 0:
                raise ValueError("Image name already in use")
        server = run(["docker", "version", "--format", "{{.Server.Version}}"]).stdout.strip()
        try:
            if not Engine.local_ports(server):
                raise ValueError("Docker Engine 28+ required")
        except SetupError as exc:
            raise ValueError("Unknown Docker Engine version") from exc
        self.command(self.project, ["-f", str(HERE / "compose.yaml")])
        self.built = roles
        self.main("build", "shop", *([] if transport_only else ["observer", "waf"]), timeout=1200)
        if tor:
            base = self.command(
                "panicless-onion-" + uuid4().hex[:12], ["-f", str(HERE / "onion/compose.yaml")]
            )
            run([*base, "build", "transport"], timeout=1200)
        if transport_only:
            return
        if measure:
            run(
                [
                    "docker",
                    "build",
                    "--label",
                    LABEL + "=" + self.project,
                    "--tag",
                    self.tag("measure"),
                    "-f",
                    str(ROOT / "bench/Dockerfile"),
                    str(ROOT),
                ],
                timeout=1200,
            )
        self.main(
            "up", "--wait", "--wait-timeout", "90", "--no-build", "--pull", "never", timeout=150
        )
        for service, (internal, _) in BINDINGS.items():
            raw = self.main("port", service, str(internal)).stdout.strip()
            match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{3,4})", raw)
            if (
                not match
                or not 1024 <= int(match[1]) <= 65535
                or int(match[1]) in {18765, 18766, 18767, *self.ports.values()}
            ):
                raise ValueError("Unexpected published host binding")
            self.ports[service] = int(match[1])

    def stop(self):
        if not self.built:
            return
        if not self.transport_only:
            self.main("down", "--volumes", "--timeout", "5")
        for role in sorted(self.built):
            tag = self.tag(role)
            label = run(
                [
                    "docker",
                    "image",
                    "inspect",
                    "--format",
                    '{{index .Config.Labels "io.panicless.acceptance"}}',
                    tag,
                ],
                required=False,
            )
            if label.returncode == 0:
                if label.stdout.strip() != self.project:
                    raise ValueError("Unexpected label on disposable image")
                run(["docker", "image", "rm", tag])


@contextmanager
def disposable(*, tor=False, measure=False, transport_only=False):
    if LIVE.get():
        raise ValueError("Nested lab")
    with TemporaryDirectory(prefix="panicless-qa-") as directory:
        lab = Lab(Path(directory), transport_only=transport_only)
        token = LIVE.set(lab)
        try:
            lab.start(tor=tor, measure=measure)
            yield lab
        finally:
            try:
                lab.stop()
            finally:
                LIVE.reset(token)


def execute(task, *, tor=False, measure=False):
    """Run on a disposable shop. Startup and cleanup errors must never trigger fallback."""
    try:
        with disposable(tor=tor, measure=measure):
            return task()
    except LAB_ERRORS:
        print(
            "Не удалось выполнить проверку на отдельном стенде Docker. "
            "Проверьте доступность Docker, свободное место и завершение очистки.",
            file=sys.stderr,
        )
        return 2


def benchmark(task, *, measure=False, diagnostic=None):
    parser = argparse.ArgumentParser(description="Измерение на MyShop", allow_abbrev=False)
    parser.add_argument(
        "--isolated", action="store_true", help="Временный магазин на свободных портах"
    )
    if diagnostic is not None:
        parser.add_argument(
            "--diagnose", action="store_true", help="Сверить историю обучения на отдельном стенде"
        )
    args = parser.parse_args()
    if diagnostic is not None and args.diagnose:
        if not args.isolated:
            parser.error("Для --diagnose нужен --isolated")
        task = diagnostic
    if args.isolated:
        return execute(task, measure=measure)
    return task()
