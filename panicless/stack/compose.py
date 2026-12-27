"""Constrained local Compose specification. No execution of user-provided YAML."""

from typing import Annotated, Self

from pydantic import Field, model_validator

from ..models import Record
from .jobs import Cycle
from .mode import Policy, initial
from .settings import Ingress, Installation, Site, fingerprint

type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]

BASE = dict(
    pull_policy="never",
    restart="unless-stopped",
    cap_drop=["ALL"],
    security_opt=["no-new-privileges:true"],
    pids_limit=64,
    logging={"driver": "none"},
    mem_limit="384m",
    cpus=1,
    tmpfs=["/tmp:size=32m,mode=1777,noexec,nosuid,nodev"],
)
APP_HEALTH = [
    "CMD",
    "python",
    "-c",
    "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/health',timeout=2).close()",
]
OBSERVER_HEALTH = [
    "CMD",
    "python",
    "-c",
    "from urllib.request import urlopen; urlopen('http://127.0.0.1:8090/health',timeout=2).close()",
]


class Deployment(Record):
    config: Installation
    builds: dict[str, Digest]
    images: dict[str, Digest]
    policies: dict[Ingress, Policy] = Field(default_factory=dict)
    cycle: Cycle | None = None

    def same_example(self, other: Self) -> bool:
        return self.images.get("app") == other.images.get("app") and self.builds.get(
            "app"
        ) == other.builds.get("app")

    def scope(self, ingress):
        return profile_key(self.config, ingress, self.cycle)

    def policy(self, ingress: str) -> Policy:
        return self.policies.get(ingress, initial(self.config))

    @model_validator(mode="after")
    def check_keys(self) -> Self:
        if set(self.policies) - set(self.config.listeners):
            raise ValueError("Missing listener")
        for policy in self.policies.values():
            policy.check(self.config)
        keys = {"gateway", "observer"}
        if self.config.application.example:
            keys.add("app")
        if set(self.builds) != keys or set(self.images) != keys:
            raise ValueError("Invalid images")
        return self

    def spec(self, site: Site) -> dict:
        if self.config.instance != site.config.instance:
            raise ValueError("Wrong instance")
        return manifest(self.config, self.builds, self.policies, self.cycle)


def image_name(key, signature):
    return "panicless-kit-" + key + ":" + signature[:24]


def bind(port: int, internal: int):
    return f"127.0.0.1:{port or ''}:{internal}"


def healthy(command):
    return dict(test=command, interval="8s", timeout="4s", retries=5, start_period="5s")


def profile_key(config: Installation, ingress: str, cycle: Cycle | None):
    if cycle is None:
        return config.scope(ingress)
    digest = fingerprint([config.scope(ingress), cycle.model_dump()])
    return "edge." + ingress + "." + digest


def manifest(
    config: Installation, builds: dict, policies: dict | None = None, cycle: Cycle | None = None
) -> dict:
    images = {k: image_name(k, h) for k, h in builds.items()}
    app = config.application
    services = {}
    volumes = {}
    networks = {}
    if app.network:
        networks["origin"] = dict(external=True, name=app.network)
    monitor = "monitor"
    networks[monitor] = {
        "driver": "bridge",
        "driver_opts": {
            "com.docker.network.bridge.enable_ip_masquerade": "false",
            "com.docker.network.bridge.enable_icc": "false",
        },
    }
    for ingress, listener in sorted(config.listeners.items()):
        policy = (policies or {}).get(ingress, initial(config))
        identity = [config.model_dump(), policy.model_dump()]
        if cycle:
            identity.append(cycle.model_dump())
        settings = fingerprint(identity)
        front = "front-" + ingress
        # The app only needs to reach its own gateway, the observer uses a private socket.
        networks[front] = (
            {
                "driver": "bridge",
                "driver_opts": {"com.docker.network.bridge.enable_ip_masquerade": "false"},
            }
            if app.example
            else {}
        )
        origin = "origin"
        if app.example:
            services["app-" + ingress] = {
                **BASE,
                "image": images["app"],
                "read_only": True,
                "networks": {front: {"aliases": ["app"]}},
                "environment": dict(
                    MYSHOP_BUILD="C", MYSHOP_INGRESS=ingress, PANICLESS_APP_LOCAL="1"
                ),
                "healthcheck": healthy(APP_HEALTH),
            }
        scope = profile_key(config, ingress, cycle)
        observer = "observer-" + ingress
        edge = "gateway-" + ingress
        signals = "signals-" + ingress
        profile = "profile-" + scope[-20:]
        labels = {"io.panicless.settings": settings, "io.panicless.ingress": ingress}
        volumes[signals] = {}
        volumes[profile] = {"labels": {"io.panicless.instance": config.instance}}
        services[observer] = {
            **BASE,
            "image": images["observer"],
            "read_only": True,
            "labels": labels,
            "networks": [monitor],
            "ports": [bind(listener.panel_port, 8090)],
            "environment": {
                "PANICLESS_SCOPE": scope,
                "PANICLESS_PROJECT": config.project,
                "PANICLESS_APPLICATION": app.example or "custom",
                "PANICLESS_BUILD": cycle.build
                if cycle
                else ("C" if app.example else config.environment),
            },
            "volumes": [signals + ":/run/panicless", profile + ":/state"],
            "sysctls": {"net.unix.max_dgram_qlen": 512},
            "healthcheck": healthy(OBSERVER_HEALTH),
        }
        backend = {
            "BACKEND": app.upstream,
            "PORT": "8080",
            "SERVER_NAME": "localhost",
            "MODSEC_RULE_ENGINE": "On",
            "MODSEC_AUDIT_ENGINE": "Off",
            "MODSEC_AUDIT_LOG": "/dev/null",
            "NGINX_WORKER_PROCESSES": "1",
            "PANICLESS_MODE": policy.mode,
            "PANICLESS_LIMITS": ",".join(map(str, policy.approved)),
            "MYSHOP_EXPORT_GUARD": "enforce" if policy.legacy(config) else "off",
            "MYSHOP_ORDER_GUARD": "enforce" if policy.legacy(config) else "off",
        }
        services[edge] = {
            **BASE,
            "image": images["gateway"],
            "labels": labels,
            "environment": backend,
            "ports": [bind(listener.port, 8080)],
            "networks": [front, *([origin] if origin in networks else [])],
            "depends_on": {observer: {"condition": "service_started", "required": False}},
            "volumes": [
                {
                    "type": "volume",
                    "source": signals,
                    "target": "/run/panicless",
                    "read_only": True,
                    "volume": {"nocopy": True},
                }
            ],
            "healthcheck": healthy(
                [
                    "CMD",
                    "curl",
                    "--silent",
                    "--fail",
                    "--max-time",
                    "3",
                    "http://127.0.0.1:8080" + app.health,
                ]
            ),
        }
        if app.example:
            services[edge]["depends_on"]["app-" + ingress] = {"condition": "service_healthy"}
        elif not app.network:
            services[edge]["extra_hosts"] = ["host.docker.internal:host-gateway"]

    return dict(services=services, volumes=volumes, networks=networks)
