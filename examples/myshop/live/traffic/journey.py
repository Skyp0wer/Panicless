"""Fixed successful visits to the bundled shop, only inside its private namespace."""

import json
import sys
import time
from contextlib import closing
from http.client import HTTPConnection

from check_shop import check_role, public_reads, request, require
from control import measure_all


def read():
    with closing(HTTPConnection("127.0.0.1", 8090, timeout=2)) as client:
        client.request("GET", "/snapshot.json")
        response = client.getresponse()
        require(response.status == 200 and response.getheader("Cache-Control") == "no-store")
        return json.loads(response.read(131072))


def ready():
    for _ in range(80):
        try:
            _, body = request("/health")
            require(json.loads(body) == {"build": "C", "ingress": "web"})
            if read()["delivery"] == "live":
                return
        except (OSError, ValueError):
            pass
        time.sleep(0.1)
    raise ValueError("No current response from MyShop and its observer")


def visit(catalog, *, first=False, ingress="web"):
    # 15 successful reads + the existing five-step manager journey, including
    # an actual order and verified CSV. Only the mix of the reads varies.
    # Tor circuit setup can briefly dominate the elapsed time of a short
    # burst. Pace the synthetic reads, leaving the observer's real clock alone.
    pause = 0.2 if ingress == "onion" else 0.025
    product = None
    paths = ["/"] * 2 + ["/api/products"] * catalog + ["/api/me"] * (13 - catalog)
    with public_reads(ingress) as read_public:
        for index, path in enumerate(paths):
            _, body = read_public(path)
            if first and index == 0:
                # See the very first event before a complete group is available.
                for _ in range(60):
                    partial = read()
                    require(partial["storage_ok"] and partial["delivery"] == "live")
                    if partial["partial"]:
                        break
                    time.sleep(0.05)
                require(
                    partial["partial"] == partial["minute"] == 1 and not partial["state"]["groups"]
                )
            if path == "/api/products":
                product = json.loads(body)[0]
            if path == "/api/me":
                require(json.loads(body) == {"role": None})
            time.sleep(pause)
    require(check_role("manager", product, "C", ingress)["decision"] == "allow")


def exercise(stage):
    from workload import require_isolation

    require_isolation()
    if stage == "absent":
        # The observer is deliberately stopped only in this throwaway environment.
        try:
            read()
        except ConnectionRefusedError:
            pass
        else:
            raise ValueError("Observer still available")
        response, data = request("/api/products")
        require(bool(json.loads(data)))
        return {"catalog": response.status, "controls": [r["status"] for r in measure_all()]}
    ready()
    before = read()
    if stage == "read":
        return before
    # Fifteen reads per visit. In the variable series, one product
    # read becomes a session check on each shifted visit.
    visits = {
        "stable": (10,) * 24,
        "subtle": (9,) * 12,
        "pair": (4, 4),
        "triple": (4, 4, 4),
        "settle": (10, 10),
        "variable": (12, 10, 10, 12) * 4,
        "drift": (11, 9, 9, 11) * 4,
    }
    if stage in visits:
        for catalog in visits[stage]:
            visit(catalog)
        number = len(visits[stage])
    elif stage == "start":
        request("/shop.css")
        _, script = request("/shop.js")
        require(
            all(x in script for x in (b"export-cooldown", b"checkout-cooldown", b"orders-cooldown"))
        )
        request("/simple.css")
        require([r["status"] for r in measure_all()] == [200, 403, 200])
        for i in range(5):
            visit(10, first=i == 0)
    elif stage == "alternate":
        for _ in range(5):
            visit(1)
    elif stage in ("normal", "shift", "return"):
        visit({"normal": 9, "shift": 1, "return": 10}[stage])
    else:
        raise ValueError("Unknown exercise")
    if stage not in visits:
        number = 5 if stage in ("start", "alternate") else 1
    target = before["state"]["groups"] + number
    for _ in range(60):
        item = read()
        if item["state"]["groups"] == target and item["partial"] == 0:
            return item
        time.sleep(0.05)
    raise ValueError("Missing or extra MyShop events")


if __name__ == "__main__":
    print(json.dumps(exercise(sys.argv[1])))
