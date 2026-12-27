"""Disposable owned Docker fixtures. No configurable hosts or published origin ports."""

import json
import re
import time
from contextlib import ExitStack, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from installer_check import command, require

from panicless.sdk import HEADERS
from panicless.stack.compose import image_name
from panicless.stack.engine import Engine, receipt
from panicless.stack.settings import Site

HERE = Path(__file__).resolve().parent
LIMITS = [
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    "64",
    "--memory",
    "256m",
    "--cpus",
    "1",
    "--tmpfs",
    "/tmp:size=16m,mode=1777,noexec,nosuid,nodev",
    "--log-driver",
    "none",
]
MARKER = "private-test-canary-not-for-storage"


def container(stack, engine, network, image, *args):
    container_id = engine.run(
        "run", "--detach", "--rm", "--network", network, *LIMITS, "--pull", "never", image, *args
    )
    require(re.fullmatch(r"[a-f0-9]{64}", container_id), "Unconfirmed container")
    stack.callback(engine.run, "stop", "--time", "4", container_id, timeout=15, optional=True)
    return container_id


def raw(port, method, path, body=None, cookie=""):
    client = HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Cookie": cookie} if cookie else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        client.request(method, path, json.dumps(body) if body is not None else None, headers)
        r = client.getresponse()
        data = r.read(1024 * 1024)
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data
    finally:
        client.close()


class Service:
    def __init__(self, name, directory, engine, container_id):
        self.name, self.directory, self.engine, self.container_id = (
            name,
            directory,
            engine,
            container_id,
        )
        self.cookie = ""
        self.count = 0
        self.expected = []

    def cli(self, *args, **kwargs):
        return command(self.directory, *args, **kwargs)

    def start(self, *args):
        data = self.cli("up", *args)
        self.ports = data["listeners"][0]["ports"]
        return data

    def req(self, path, code=200, body=None, *, action=None, role=None, method=None):
        method = method or ("POST" if body is not None else "GET")
        status, h, data = raw(self.ports["gateway"], method, path, body, self.cookie)
        require(
            status == code and h.get("x-panicless-proxy"),
            f"{self.name} expected {code}, got {status}",
        )
        require(not any(k.lower() in h for k in HEADERS), "Leaking application assertions")
        if "set-cookie" in h:
            self.cookie = h["set-cookie"].split(";", 1)[0]
        if h["x-panicless-upstream"] == "1":
            self.count += 1
        if action and role:
            self.expected.append((self.name + "." + action, role, code))
        return data

    def login(self, role):
        previous = self.cookie
        require(
            json.loads(self.req("/session", body={"role": role}))["role"] == role
            and self.cookie != previous
            and re.fullmatch(re.escape(self.name) + r"_session=[0-9a-f]{64}", self.cookie),
            "No demo session",
        )

    def snapshot(self):
        code, _, data = raw(self.ports["observer"], "GET", "/snapshot.json")
        require(
            code == 200 and MARKER.encode() not in data and b"_session=" not in data,
            "Invalid snapshot",
        )
        return json.loads(data)

    def rows(self, kind):
        require(kind in ("events", "decisions"), "Unknown fixture file")
        data = self.engine.run("exec", self.container_id, "cat", f"/tmp/{kind}.jsonl")
        require(MARKER not in data and "_session=" not in data, "Fixture data in events")
        return [json.loads(x) for x in data.splitlines()]

    def gateway_id(self):
        deploy = receipt(self.engine.site)
        require(
            self.engine.ports(deploy, "web").get("gateway") == self.ports["gateway"],
            "Unexpected gateway",
        )
        return self.engine.invoke(deploy, "ps", "--quiet", "gateway-web")

    def proxy(self, path):
        # Exercise the generated location with another Nginx inside this fixture's namespace.
        snippet = self.cli("proxy", "--shared-network-namespace")["nginx"]
        require(f"127.0.0.1:{self.ports['gateway']};" in self.cli("proxy")["nginx"], "Wrong port")
        config = (
            """error_log /dev/stderr crit;
pid /tmp/test.pid;
events {}
http {
    access_log off;
    client_body_temp_path /tmp/body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
    server {
        listen 127.0.0.1:9070;
"""
            + snippet
            + "\n}\n}\n"
        )
        gateway = self.gateway_id()
        base = image_name("gateway", receipt(self.engine.site).builds["gateway"])
        recipe = (
            f"FROM {base}\nCOPY nginx.conf /etc/nginx/test.conf\n"
            'ENTRYPOINT ["nginx","-c","/etc/nginx/test.conf","-g","daemon off;"]\n'
            "CMD []\n"
        )
        signature, _ = self.engine.build(
            "adapter", {"nginx.conf": config.encode(), "Dockerfile": recipe.encode()}
        )
        with ExitStack() as stack:
            ident = container(
                stack, self.engine, "container:" + gateway, image_name("adapter", signature)
            )
            for _ in range(10):
                out = self.engine.run(
                    "exec",
                    ident,
                    "curl",
                    "-sSf",
                    "--max-time",
                    "3",
                    "http://127.0.0.1:9070" + path,
                    optional=True,
                )
                if out:
                    self.count += 1
                    return json.loads(out)
                time.sleep(0.1)
            raise ValueError("No response through generated Nginx adapter")


@contextmanager
def fixture(name, *, routes=True, init=(), start=True):
    require(name in ("booking", "tasks"), "Only owned examples")
    with TemporaryDirectory(prefix="panicless-" + name + "-") as work, ExitStack() as stack:
        d = Path(work)
        network = "panicless-" + name + "-" + uuid4().hex[:12]
        origin = HERE / name
        args = [
            "init",
            "--name",
            name,
            "--upstream",
            "http://" + name + ":8000",
            "--network",
            network,
            "--yes",
            *init,
        ]
        if routes:
            args.extend(["--routes", str(origin / "routes.json")])
        command(d, *args)
        engine = Engine(Site(d / "panicless.json"))
        with engine.site.lock():
            engine.connect()
        language, adapter = (
            ("python", "panicless_adapter.py") if name == "booking" else ("node", "panicless.mjs")
        )
        command(d, "sdk", language, "--out", adapter)
        context = {
            "Dockerfile": (origin / "Dockerfile").read_bytes(),
            adapter: (d / adapter).read_bytes(),
        }
        if name == "booking":
            context["app.py"] = (origin / "app.py").read_bytes()
            context["requirements.txt"] = (
                HERE.parent / "myshop/live/requirements.txt"
            ).read_bytes()
        else:
            context["service.mjs"] = (origin / "service.mjs").read_bytes()
            context["routes.json"] = (origin / "routes.json").read_bytes()
        signature, _ = engine.build(name, context)
        net = engine.run("network", "create", "--internal", network)
        require(re.fullmatch(r"[a-f0-9]{64}", net), "Invalid network ID")
        stack.callback(engine.run, "network", "rm", net)
        # Each network has a single independently run service with a fixed DNS alias.
        ident = engine.run(
            "run",
            "--detach",
            "--rm",
            "--network",
            network,
            "--network-alias",
            name,
            *LIMITS,
            "--pull",
            "never",
            image_name(name, signature),
        )
        require(re.fullmatch(r"[a-f0-9]{64}", ident), "Unknown origin")
        stack.callback(engine.run, "stop", "--time", "4", ident, timeout=15, optional=True)
        service = Service(name, d, engine, ident)
        stack.callback(service.cli, "down", "--purge")
        if start:
            service.start()
        yield service
