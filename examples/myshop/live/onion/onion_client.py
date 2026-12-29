"""Private hs-v3-min acceptance test. No public network, configurable hosts or saved keys."""

import json
import os
import re
import socket
import subprocess
import sys
import time
from contextlib import closing
from functools import cache
from http.client import HTTPConnection, HTTPException
from pathlib import Path

import socks
from check_shop import collect, require
from control import measure_all

CHUTNEY = "/opt/chutney/chutney"
# Chutney owns 8000..8008 in the shared, loopback-only network namespace.
SHOP_PORT = 18000


def _isolated():
    online = {
        name
        for _, name in socket.if_nameindex()
        if int(Path("/sys/class/net", name, "flags").read_text(), 16) & 1
    }
    require(online == {"lo"} and len(Path("/proc/net/route").read_text().splitlines()) == 1)
    require(os.getenv("MYSHOP_INGRESS") == "onion" and os.getenv("MYSHOP_LAB") is None)


def _forbid_dns(event, args):
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        require(args[0] in ("127.0.0.1", b"127.0.0.1"))


@cache
def _endpoint():
    nodes = json.loads(Path("/tmp/ct/nodes/network.json").read_bytes())["nodes"]
    (service,) = [n for n in nodes if n["is_hs"]]
    (client,) = [n for n in nodes if n["is_client"]]
    require(len(nodes) == 9 and client["socksport_endpoints"] == ["127.0.0.1:9007"])
    require((service["hs_target_address"], service["hs_targetport"]) == ("127.0.0.1", 4747))
    require(re.fullmatch(r"[a-z2-7]{56}\.onion", service["hs_hostname"]))
    require(service["hs_virtport"] == 5858)
    return service["hs_hostname"], service["hs_virtport"]


class _OnionConnection(HTTPConnection):
    def connect(self):
        # The local Tor client receives the service name. The OS never resolves it.
        sock = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.set_proxy(socks.SOCKS5, "127.0.0.1", 9007, rdns=True)
            sock.settimeout(self.timeout)
            sock.connect(_endpoint())
            self.sock = sock
        except Exception:
            sock.close()
            raise


def local_service():
    # Keep the transient service name out of HTTP headers.
    return _OnionConnection("localhost", timeout=15)


class ShopNotListening(RuntimeError):
    """The demo origin never opened its own local port."""


class ShopStopped(RuntimeError):
    """The origin process exited before the health check."""


def _shop_ready(server):
    # Only a refused connect is safe to repeat. Once connected, validate the
    # first response. This separate start-up budget never applies to a visit.
    deadline = time.monotonic() + 15
    while server.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ShopNotListening
        with closing(HTTPConnection("127.0.0.1", SHOP_PORT, timeout=min(remaining, 1))) as conn:
            try:
                conn.connect()
            except ConnectionRefusedError:
                pause = min(0.1, deadline - time.monotonic())
                if pause > 0:
                    time.sleep(pause)
                continue
            require(time.monotonic() < deadline)
            conn.request("GET", "/health")
            res = conn.getresponse()
            require(
                res.status == 200
                and json.loads(res.read()) == {"build": "C", "ingress": "onion"}
                and time.monotonic() < deadline
            )
            return
    raise ShopStopped


def _ready():
    # The HS descriptor may still be propagating after bootstrap.
    for _ in range(10):
        try:
            with closing(local_service()) as conn:
                conn.request("GET", "/health")
                response = conn.getresponse()
                if response.status == 200 and json.loads(response.read()) == {
                    "build": "C",
                    "ingress": "onion",
                }:
                    require(response.headers.get("X-Panicless-Proxy") == "modsecurity-crs/4.32.0")
                    return
        except OSError:
            pass
        time.sleep(2)
    raise RuntimeError("HS unavailable")


def start_network(stage):
    require(stage in ("init", "bootstrap"))
    args = ["init", "--net", "hs-v3-min"] if stage == "init" else ["bootstrap"]
    print(f"Chutney · {stage}", file=sys.stderr, flush=True)
    # Tool output may contain private endpoints. The lab container is ephemeral.
    subprocess.run(
        [CHUTNEY, *args],
        cwd="/tmp",
        # Nine Tor processes share 1 GiB. Keep glibc's initial 128 KiB mmap
        # threshold fixed so large temporary allocations can return to the OS.
        env={**os.environ, "MALLOC_MMAP_THRESHOLD_": "131072"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=330,
        check=True,
    )


def main():
    stage = "изоляция"
    try:
        _isolated()
        sys.addaudithook(_forbid_dns)
        for stage in ("init", "bootstrap"):
            start_network(stage)
        _isolated()
        stage = "транспорт"
        with subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "shop:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(SHOP_PORT),
                "--no-proxy-headers",
                "--no-access-log",
                "--log-level",
                "warning",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as server:
            try:
                stage = "ответ /health при запуске MyShop"
                _shop_ready(server)
                stage = "передача через onion"
                _ready()
                traffic = {}
                if os.getenv("MYSHOP_STREAM_TEST") == "1":
                    stage = "наблюдение"
                    from stream_check import exercise

                    traffic["traffic"] = exercise()
                stage = "HTTP"
                result, code = collect()
                stage = "WAF"
                try:
                    counts = measure_all()
                except (ValueError, OSError, HTTPException):
                    # An unavailable canary is distinct from a missing application decision.
                    counts = None
                _isolated()
                print(json.dumps({"application": result, "measurements": counts, **traffic}))
                return code
            finally:
                server.terminate()
    except Exception as error:
        if isinstance(error, ShopNotListening):
            stage = "открытие порта MyShop"
        elif isinstance(error, ShopStopped):
            stage = "работа процесса MyShop"
        print(f"Не удалось подтвердить этап «{stage}» в изолированном стенде.", file=sys.stderr)
        return 2
