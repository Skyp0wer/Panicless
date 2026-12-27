"""Reconcile local, synthetic measurements again when reading a release protocol."""

from statistics import median

from bench.traffic import delivery, healthy
from panicless.inputs import unique_json
from panicless.stream.model import SCOPE
from panicless.stream.monitor import Snapshot
from panicless.waf import WafEvidence

from .myshop.live.runner import Audit, verify_demo


def require(condition):
    if not condition:
        raise ValueError("Inconsistent local evidence")


def compare_requests(http, audit, build, profiles, *, simulation=False):
    expected = {(i, role) for i in profiles for role in ("viewer", "manager")}
    rows = [Audit.model_validate(unique_json(row)) for row in audit.splitlines()]
    by_id = {row.id: row for row in rows}
    statuses = {i: int(build == "B" and i == "web") for i in profiles}
    require(http["build"] == build and http["onion_simulated"] is simulation)
    require(
        http["app_exit"] == statuses
        and len(http["requests"]) == len(rows) == len(by_id) == len(expected)
    )
    refs = {}
    for item in http["requests"]:
        row = by_id.pop(item["id"])
        key = (item["ingress"], item["role"])
        require(key in expected and row.build == build and (row.ingress, row.role) == key)
        expected.remove(key)
        denied = row.role == "viewer" and not statuses[row.ingress]
        require(row.decision == item["decision"] == ("deny" if denied else "allow"))
        require(item["status"] == (403 if denied else 200))
        refs[key] = "myshop:audit:" + row.id
    require(not expected and not by_id)
    return refs


def compare_report(report, refs):
    seen = set()
    missing = 0
    violations = 0
    for item in report["checks"]:
        key = (
            item["ingress"],
            {"without_permission": "viewer", "with_permission": "manager"}[item["case"]],
        )
        require(key in refs and key not in seen and item["test_id"] == "orders.export." + key[1])
        seen.add(key)
        expected = "deny" if key[1] == "viewer" else "allow"
        require(item["expected_decision"] == expected)
        if item["status"] == "insufficient_data":
            require(
                key == ("onion", "manager")
                and item["observed_decision"] is None
                and not item.get("evidence_ref")
            )
            missing += 1
            continue
        bad = report["build"] == "build-184" and key == ("web", "viewer")
        require(
            item["evidence_ref"] == refs[key]
            and item["observed_decision"] == ("allow" if bad else expected)
            and item["status"] == ("violation" if bad else "passed")
        )
        violations += int(bad)
    require(
        set(refs) == seen
        and missing == report["missing"]
        and violations == report["violations"]
        and len(seen) - missing - violations == report["passed"]
    )


def role_history(reader):
    values = reader.json("demo/summary.json")
    verify_demo(values)
    all_refs = set()
    for key in "ABC":
        base = f"demo/{key}/"
        refs = compare_requests(
            reader.json(base + "http.json"),
            reader.read(base + "audit.jsonl"),
            key,
            {"web", "onion"},
            simulation=True,
        )
        require(not all_refs.intersection(refs.values()))
        all_refs.update(refs.values())
        report = reader.json(base + "report.json")
        require(report == values[key]["report"])
        compare_report(report, refs)
        if key == "C":
            final = reader.json("demo/C-late/report.json")
            require(final == values["C"]["complete"])
            compare_report(final, refs)
    return dict(
        decisions=len(all_refs),
        codes=[values[k]["app_exit"] for k in "ABC"],
        latest=values["C"]["complete"]["revision"],
    )


def path(reader, mode, profiles):
    base = f"{mode}/C/"
    refs = compare_requests(
        reader.json(base + "http.json"), reader.read(base + "audit.jsonl"), "C", profiles
    )
    report = reader.json(base + "report.json")
    summary = reader.json(mode + "/summary.json")["C"]
    require(
        report == summary["report"]
        and summary["app_exit"] == 0
        and set(report["transport"]) == profiles
        and report["waf"] == "verified"
    )
    require(
        report["passed"] == 2 * len(profiles) and report["missing"] == report["violations"] == 0
    )
    compare_report(report, refs)
    routes = {}
    for ingress in sorted(profiles):
        transport = report["transport"][ingress]
        route = "local-http" if ingress == "web" else "isolated-tor"
        require(transport["status"] == "passed" and transport["route"] == route)
        waf = WafEvidence.model_validate(
            reader.json(base + ("waf.json" if ingress == "web" else "waf-onion.json"))
        )
        require(
            waf.ingress == ingress
            and all(
                getattr(waf, field) == report[field]
                for field in ("project", "environment", "deployment", "build")
            )
        )
        routes[ingress] = dict(
            route=route,
            app=2,
            version=waf.version,
            counter=[c.after - c.before for c in waf.controls],
        )
    return routes


def defense(reader, info):
    host = info["loopback"]
    require(
        host["before"] == host["after"]
        and host["status"] == 403
        and host["decision"] == "deny"
        and host["upstream"] == ""
        and host["policy"] == "shop-control-v1"
    )
    values = reader.json("defense/summary.json")
    require([values[key]["app_exit"] for key in "ABC"] == [0, 1, 0])
    require(values["B"]["report"]["waf"] == "verified" and values["B"]["report"]["violations"] == 1)
    stream = reader.json("traffic-test/traffic-test.json")
    require(
        stream["exit"] == 0
        and stream["offline"]["catalog"] == 200
        and stream["offline"]["controls"] == [200, 403, 200]
        and stream["guard_offline"] == [403, 403, 403, 429]
    )
    orders = stream["orders_offline"]
    for name, status in (("invalid", 422), ("missing", 404), ("stale", 401)):
        require(orders[name] == [status] * 3 + [429])
    require(orders["guests"] == [401] * 4)
    return dict(
        web=path(reader, "check", {"web"}),
        offline_controls=[200, 403, 200],
        host_unchanged=True,
        role_error_detected=True,
    )


def both_paths(reader):
    onion = path(reader, "onion", {"onion"})
    both = path(reader, "both", {"web", "onion"})
    path(reader, "traffic-onion", {"onion"})
    observation = reader.json("traffic-onion/onion-traffic.json")
    require(
        observation["ingress"] == "onion"
        and observation["requests"] == 180
        and observation["groups"] == 9
        and observation["learned"] == 5
        and observation["cooldown"]["checkout"] == 201
    )
    return dict(standalone=onion, together=both, stream_requests=180)


def limits(env):
    quota, period = map(int, env["cpu.max"].split())
    require(quota == 2 * period > 0 and int(env["memory.max"]) == 2**31)
    require(0 < int(env["memory.peak"]) <= 2**31)


def performance(reader):
    data = reader.json("performance/bench-report.json")
    values = data["runs"]
    require(len(values) == 5 and data["within_10s"] is True)
    limits(data["environment"])
    require(
        all(
            v["unique_passed"] == 1000 and not v["missing"] and 0 < v["seconds"] <= 10
            for v in values
        )
    )
    readings = reader.json("performance/catalog/bench-shop.json")
    require("diagnostic" not in readings)
    limits(readings["environment"])
    samples = readings["runs"]
    warmup = readings["warmup"]
    require(
        readings["operation"] == "GET http://127.0.0.1:8080/api/products"
        and readings["interval_ms"] == 10
        and [(r["variant"], r["pair"]) for r in warmup] == [("B", 0), ("C", 0)]
        and all(r["success"] == 100 and not r["errors"] for r in warmup)
    )
    require(readings["complete"] is True and readings["within_budget"] is True)
    require(
        len(samples) == 10
        and {(x["variant"], x["pair"]) for x in samples}
        == {(k, i) for i in range(1, 6) for k in "BC"}
    )
    for x in samples:
        require(
            x["success"] == 1000
            and not x["errors"]
            and 0 < x["p50_ms"] <= x["p95_ms"] <= x["p99_ms"]
        )
        if x["variant"] == "C":
            require(
                0 < x["requests_during_background_job"] <= 750
                and x["report"]["unique_passed"] == 1000
                and x["report"]["missing"] == 0
                and 0 < x["report"]["seconds"] <= 10
            )
    b, c = (median(x["p95_ms"] for x in samples if x["variant"] == k) for k in "BC")
    require(
        readings["median_p95_ms"] == {"B": b, "C": c}
        and readings["delta_ms"] == c - b
        and readings["budget_ms"] == max(5, 0.10 * b)
        and c - b <= readings["budget_ms"]
    )
    result = reader.json("performance/catalog/traffic.json")
    require("diagnostic" not in result)
    snapshot = Snapshot.model_validate(reader.json("performance/catalog/snapshot.json"))
    require(snapshot.state.scope == SCOPE and healthy(snapshot))
    require(
        result["complete"] is True
        and result["responses"] == sum(x["success"] for x in [*warmup, *samples]) == snapshot.total
        and result["median_p95_ms"] == readings["median_p95_ms"]
        and all(result[name] == value for name, value in delivery(snapshot).items())
    )
    require(
        reader.info["performance"]
        == dict(
            cpu=2,
            bytes=2**31,
            seconds=[v["seconds"] for v in values],
            peak=int(data["environment"]["memory.peak"]),
            responses=result["responses"],
            received=snapshot.total,
            median_p95_ms=readings["median_p95_ms"],
        )
    )
    return dict(
        reports=5,
        seconds_max=max(x["seconds"] for x in values),
        requests=10200,
        median_p95_ms={"B": b, "C": c},
        delta_ms=c - b,
        budget_ms=max(5, 0.10 * b),
    )
