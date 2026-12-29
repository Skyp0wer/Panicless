"""Constrained local Compose specification. No execution of user-provided YAML."""

from typing import Annotated, Self

from pydantic import Field, model_validator

from ..models import Record
from .bundle import canary
from .jobs import Cycle
from .mode import Policy, initial
from .selector import VERSION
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
OWNER_CLIENT = ("python", "-I", "-S", "-B", "/opt/panicless/selector.py")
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


OLD_CRS = "4.32.0"  # Fixed meaning of receipts written before the pin field.


class Deployment(Record):
    config: Installation
    builds: dict[str, Digest]
    images: dict[str, Digest]
    policies: dict[Ingress, Policy] = Field(default_factory=dict)
    cycle: Cycle | None = None
    # A direct rollback must leave a receipt readable by pre-relay CLIs.
    crs: str = Field(default=OLD_CRS, pattern=f"^{VERSION}$", exclude_if=lambda s: s == OLD_CRS)
    alternates: list[Ingress] = Field(default_factory=list, exclude_if=lambda names: not names)

    @property
    def routed(self):
        return "relay" in self.images

    def lane(self, ingress):
        return "b" if ingress in self.alternates else "a"

    def rotated(self, entries):
        return sorted(set(self.alternates) ^ set(entries))

    def gateway(self, ingress):
        return gate(self.lane(ingress), ingress)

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
        if (
            self.alternates != sorted(set(self.alternates))
            or set(self.alternates) - set(self.config.listeners)
            or set(self.policies) - set(self.config.listeners)
        ):
            raise ValueError("Missing listener")
        for policy in self.policies.values():
            policy.check(self.config)
        keys = {"gateway", "observer"}
        if self.routed:
            keys.add("relay")
        elif self.alternates or self.crs != OLD_CRS:
            raise ValueError("Unexpected gateway selection")
        if self.config.application.example:
            keys.add("app")
        if set(self.builds) != keys or set(self.images) != keys:
            raise ValueError("Invalid images")
        return self

    def spec(self, site: Site) -> dict:
        if self.config.instance != site.config.instance:
            raise ValueError("Wrong instance")
        return manifest(
            self.config, self.builds, self.policies, self.cycle, alternates=self.alternates
        )


def gate(lane, ingress):
    return ("gateway-" if lane == "a" else "alternate-") + ingress


def readonly(volume, target):
    return dict(
        type="volume", source=volume, target=target, read_only=True, volume={"nocopy": True}
    )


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
    config: Installation,
    builds: dict,
    policies: dict | None = None,
    cycle: Cycle | None = None,
    *,
    alternates=(),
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
        lane = "b" if ingress in alternates else "a"
        edge = gate(lane, ingress)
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
            "volumes": [readonly(signals, "/run/panicless")],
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

        if "relay" in images:
            # The relay never joins the application's network. Unix sockets
            # are per installation, ingress and gateway lane.
            relay = "relay-" + ingress
            slots = {key: f"slot-{key}-{ingress}" for key in ("a", "b")}
            for slot in slots.values():
                volumes[slot] = {"labels": {"io.panicless.instance": config.instance}}
            gateway = services[edge]
            # A release boundary changes the observer's profile, not the gateway.
            gateway["labels"] = {
                **labels,
                "io.panicless.settings": fingerprint([config.model_dump(), policy.model_dump()]),
            }
            gateway["volumes"].append(slots[lane] + ":/run/slot")
            gateway["depends_on"].pop(observer)
            if not gateway["depends_on"]:
                del gateway["depends_on"]
            services[relay] = {
                **BASE,
                "image": images["relay"],
                "read_only": True,
                "labels": {
                    "io.panicless.settings": fingerprint([config.model_dump(), ingress]),
                    "io.panicless.ingress": ingress,
                },
                "networks": [monitor],
                "ports": gateway.pop("ports"),
                "environment": {
                    "HEALTH": app.health,
                    "CANARY": canary(config),
                    "SHOP": "1" if app.example else "0",
                    "INGRESS": ingress,
                },
                "volumes": [
                    signals + ":/run/panicless",
                    *(readonly(volume, "/run/" + key) for key, volume in slots.items()),
                ],
                "sysctls": {"net.unix.max_dgram_qlen": 512},
                "healthcheck": healthy(["CMD", *OWNER_CLIENT, "current"]),
            }
            collector = services[observer]
            collector["labels"] = {
                **labels,
                "io.panicless.settings": fingerprint([config.model_dump(), scope]),
            }
            collector["depends_on"] = {relay: {"condition": "service_healthy"}}
            collector["stop_grace_period"] = "15s"
            collector["environment"]["PANICLESS_SHARED_FEED"] = "1"
            collector["volumes"][0] = readonly(signals, "/run/panicless")
    return dict(services=services, volumes=volumes, networks=networks)
