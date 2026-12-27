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


def _shop_ready(server):
    for _ in range(50):
        if server.poll() is not None:
            raise RuntimeError("Shop did not bind")
        try:
            with closing(HTTPConnection("127.0.0.1", SHOP_PORT, timeout=1)) as conn:
                conn.request("GET", "/health")
                res = conn.getresponse()
                require(
                    res.status == 200
                    and json.loads(res.read()) == {"build": "C", "ingress": "onion"}
                )
                return
        except ConnectionRefusedError:
            time.sleep(0.1)
    raise RuntimeError("Shop unavailable")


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


def main():
    stage = "изоляция"
    try:
        _isolated()
        sys.addaudithook(_forbid_dns)
        for args in (["init", "--net", "hs-v3-min"], ["bootstrap"]):
            stage = args[0]
            print(f"Chutney · {stage}", file=sys.stderr, flush=True)
            # Tool output may contain private endpoints. The lab container is ephemeral.
            subprocess.run(
                [CHUTNEY, *args],
                cwd="/tmp",
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=330,
                check=True,
            )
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
                stage = "запуск MyShop"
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
    except Exception:
        print(f"Не удалось подтвердить этап «{stage}» в изолированном стенде.", file=sys.stderr)
        return 2
