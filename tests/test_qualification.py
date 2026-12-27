"""A moving or partial result cannot qualify a release, even if a command exited zero."""

import json
import tarfile
from hashlib import sha256
from io import BytesIO
from types import SimpleNamespace

import pytest
from test_myshop_live import result
from test_traffic import benchmark_samples

from examples import packages_check as packages
from examples import qualification as gate
from examples import validation
from examples.myshop.live.runner import import_release, parse_result
from panicless.stack.settings import encode


class Reader:
    def __init__(self, root):
        self.root = root

    def read(self, name):
        return (self.root / name).read_bytes()

    def json(self, name):
        return json.loads(self.read(name))


@pytest.fixture
def local(tmp_path):
    base = tmp_path / "demo"
    base.mkdir()
    history = {}
    for build in "ABC":
        probes = []
        for ingress in ("web", "onion"):
            failed = build == "B" and ingress == "web"
            row = result(build, ingress, broken=failed)
            probes.append(parse_result(build, ingress, int(failed), json.dumps(row)))
        history[build] = import_release(base, build, probes, demo=True, in_process=True)
    (base / "summary.json").write_bytes(encode(history))
    return Reader(tmp_path)


def test_late_result_bound_to_original_audit(local):
    assert validation.role_history(local) == dict(decisions=12, codes=[0, 1, 0], latest=2)
    assert all(
        v["route"] == "simulation" for v in local.json("demo/C/report.json")["transport"].values()
    )
    with pytest.raises(ValueError):
        import_release(local.root, "C", [], demo=False, in_process=True)


@pytest.mark.parametrize("change", ["http", "audit", "report", "invented", "double", "late"])
def test_mismatched_application_and_ledger_fail(local, change):
    root = local.root / "demo"
    if change == "audit":
        data = (root / "A/audit.jsonl").read_bytes()
        (root / "B/audit.jsonl").write_bytes(data)
    elif change in ("http", "double"):
        http = local.json("demo/B/http.json")
        if change == "http":
            http["requests"][0]["status"] = 403
        else:
            http["requests"][1] = http["requests"][0]
        (root / "B/http.json").write_bytes(encode(http))
    else:
        info = local.json("demo/summary.json")
        build = "C-late" if change == "late" else "B"
        row = info["C"]["complete"] if change == "late" else info["B"]["report"]
        if change == "invented":
            row["checks"][-1]["observed_decision"] = "allow"
        else:
            row["checks"][0]["evidence_ref"] = "other"
        (root / build / "report.json").write_bytes(encode(row))
        (root / "summary.json").write_bytes(encode(info))
    with pytest.raises((ValueError, KeyError)):
        validation.role_history(local)


def measured():
    data = dict(
        runs=[dict(unique_passed=1000, missing=0, seconds=1)] * 5,
        within_10s=True,
        environment={
            "cpu.max": "200000 100000",
            "memory.max": "2147483648",
            "memory.peak": "55000000",
        },
    )
    reads = dict(
        operation="GET http://127.0.0.1:8080/api/products",
        interval_ms=10,
        warmup=[dict(variant=k, pair=0, success=100, errors=0) for k in "BC"],
        environment=data["environment"].copy(),
        delta_ms=1,
        budget_ms=5,
        complete=True,
        within_budget=True,
        median_p95_ms={"B": 3, "C": 4},
        runs=[
            dict(
                variant=k,
                pair=i,
                success=1000,
                errors=0,
                p50_ms=1,
                p95_ms=3 + int(k == "C"),
                p99_ms=30,
                requests_during_background_job=3,
                report=dict(unique_passed=1000, missing=0, seconds=0.4),
            )
            for i in range(1, 6)
            for k in "BC"
        ],
    )
    traffic = dict(
        delivery="live",
        guard=True,
        orders_guard=True,
        storage_ok=True,
        sequenced=True,
        excluded=0,
        median_p95_ms={"B": 3, "C": 4},
        responses=10200,
        received=10200,
        groups=510,
        complete=True,
        partial=0,
        discarded=0,
        invalid=0,
        gaps=0,
        alerts=0,
        paused_exports=0,
        paused_order_reads=0,
        paused_checkouts=0,
    )
    return data, reads, traffic


@pytest.fixture(scope="module")
def observed():
    return benchmark_samples(10200, b"pall")[-1]


@pytest.mark.parametrize(
    "bad",
    [
        "lost",
        "speed",
        "quota",
        "pairs",
        "overlap",
        "drift",
        "counts",
        "gaps",
        "memory",
        "snapshot",
        "guard",
        "summary",
        "incorrect_median",
        "warmup",
        "background",
        "stopped",
        "alerts",
        "operation",
        "disabled",
    ],
)
def test_measured_budget_rechecked_from_runs(bad, observed):
    data, reads, traffic = measured()
    fixture = {
        "performance/bench-report.json": data,
        "performance/catalog/bench-shop.json": reads,
        "performance/catalog/traffic.json": traffic,
        "performance/catalog/snapshot.json": observed.model_dump(),
    }
    snapshot = fixture["performance/catalog/snapshot.json"]
    summary = dict(
        cpu=2,
        bytes=2**31,
        seconds=[1] * 5,
        peak=55000000,
        responses=10200,
        received=10200,
        median_p95_ms={"B": 3, "C": 4},
    )
    ev = SimpleNamespace(json=fixture.__getitem__, info=dict(performance=summary))
    assert validation.performance(ev)["delta_ms"] == 1
    if bad == "memory":
        reads["environment"]["memory.max"] = "4294967296"
    if bad == "snapshot":
        snapshot["partial"] = 1
    if bad == "guard":
        snapshot["orders_guard"] = False
    if bad == "summary":
        summary["received"] = 10201
    if bad == "incorrect_median":
        traffic["median_p95_ms"]["B"] = 2
    if bad == "warmup":
        reads["warmup"][0]["success"] = 99
    if bad == "background":
        reads["runs"][1]["report"]["missing"] = 1
    if bad == "stopped":
        snapshot["interrupted"] = True
    if bad == "alerts":
        snapshot["state"]["alerts"] = traffic["alerts"] = 1
    if bad == "operation":
        reads["operation"] = "other"
    if bad == "disabled":
        traffic["guard"] = False
    if bad == "quota":
        data["environment"]["cpu.max"] = "400000 100000"
    if bad == "lost":
        data["runs"][0]["missing"] = 1
    if bad == "speed":
        data["runs"][0]["seconds"] = 10.1
    if bad == "overlap":
        reads["runs"][1]["requests_during_background_job"] = 0
    if bad == "pairs":
        reads["runs"].pop()
    if bad == "drift":
        for row in reads["runs"]:
            if row["variant"] == "C":
                row["p95_ms"] = 10
        reads["median_p95_ms"]["C"] = 10
    if bad == "counts":
        traffic["received"] = 10199
    if bad == "gaps":
        traffic["gaps"] = 1
    with pytest.raises(ValueError):
        validation.performance(ev)


def test_only_independent_reviews_require_participants(tmp_path, monkeypatch):
    args = SimpleNamespace(phone=None, install=None, archive=None, wheel=None)
    ev = SimpleNamespace(
        common={},
        info={
            "live": dict.fromkeys(gate.MODES, 0),
            "exit": 0,
            "at": "2025-01-01",
            "source_sha256": "a" * 64,
            "package_sha256": "b" * 64,
            "tests": {},
        },
    )
    monkeypatch.setattr(gate, "controlled", lambda *a: {})
    review = gate.evaluate(ev, args)
    assert not review["criteria_passed"] and not review["public_release_authorized"]
    pending = {k for k, v in review["checks"].items() if v["status"] == "pending"}
    assert pending == {"M11", "M12"}
    args.phone = tmp_path / "bad.json"
    args.phone.write_text("{}")
    assert gate.evaluate(ev, args)["checks"]["M12"]["status"] == "failed"


def test_reject_modified_test_log_and_stale_tree(tmp_path, monkeypatch):
    tests = tmp_path / "tests.json"
    info = tmp_path / "acceptance.json"
    tests.write_bytes(encode(dict(passed=["tests.module.test_x"])))
    monkeypatch.setattr(gate.source_identity, "identity", lambda: "abc")
    row = dict(
        version=gate.review.VERSION,
        source_sha256="abc",
        package_sha256=sha256(gate.PACKAGE.read_bytes()).hexdigest(),
        tests_sha256=sha256(tests.read_bytes()).hexdigest(),
        at="2025-01-02T00:00:00+00:00",
        tests={"passed": 1},
        live={},
    )
    info.write_bytes(encode(row))
    ev = gate.Evidence(tmp_path)
    with pytest.raises(ValueError):
        gate.controlled(ev, "M09")
    with pytest.raises(gate.Pending):
        ev.live("both")
    ev.info["live"]["both"] = 2
    with pytest.raises(ValueError):
        ev.live("both")
    info.write_bytes(encode(row | dict(source_sha256="previous")))
    with pytest.raises(ValueError):
        gate.Evidence(tmp_path)
    info.write_bytes(encode(row))
    tests.write_bytes(tests.read_bytes() + b" ")
    with pytest.raises(ValueError):
        gate.Evidence(tmp_path)


@pytest.mark.parametrize("changed", ["missing", "bytes", "duplicate", "other", "symlink"])
def test_source_archive_never_extracted_or_accepted_on_mismatch(tmp_path, changed):
    p = tmp_path / (packages.PREFIX + ".tar.gz")
    value = (packages.ROOT / "pyproject.toml").read_bytes()
    name = packages.PREFIX + "/pyproject.toml"
    with tarfile.open(p, "w:gz") as t:
        for _ in range(2 if changed == "duplicate" else int(changed != "missing")):
            item = tarfile.TarInfo(name if changed != "other" else "../outside")
            if changed == "symlink":
                item.type = tarfile.SYMTYPE
                item.linkname = "/outside"
            raw = value if changed != "bytes" else b"different"
            item.size = len(raw)
            t.addfile(item, BytesIO(raw))
    with pytest.raises(ValueError):
        packages.source(p, {"pyproject.toml": sha256(value).hexdigest()})
    assert list(tmp_path.iterdir()) == [p]


@pytest.mark.parametrize("invalid", [False, 1, 2, "0", None])
def test_bad_live_exit_never_qualifies(invalid, monkeypatch):
    ev = SimpleNamespace(
        common={},
        info={
            "live": dict.fromkeys(gate.MODES, 0),
            "exit": 0,
            "tests": {},
            "at": "2026-01-01",
            "source_sha256": "a" * 64,
            "package_sha256": "b" * 64,
        },
    )
    monkeypatch.setattr(gate, "controlled", lambda *a: {})
    monkeypatch.setattr(gate, "human", lambda *a: {})
    assert gate.evaluate(ev, None)["criteria_passed"]
    ev.info["live"]["traffic"] = invalid
    assert not gate.evaluate(ev, None)["criteria_passed"]
    ev.info["live"]["traffic"] = 0
    ev.info["exit"] = invalid
    assert not gate.evaluate(ev, None)["criteria_passed"]


@pytest.mark.parametrize(
    "change",
    ["missing", "duplicate", "version", "name", "license", "file", "conflict", "valid"],
)
def test_source_metadata_identifies_the_project_and_license(tmp_path, change):
    name = packages.PREFIX
    target = tmp_path / (name + ".tar.gz")
    headers = {
        "Name": "panicless-release-core",
        "Version": packages.VERSION,
        "License-Expression": "MIT",
        "License-File": "LICENSE",
    }
    if change == "version":
        headers["Version"] += ".post1"
    if change == "name":
        headers["Name"] = "other-project"
    if change == "license":
        headers["License-Expression"] = "Unlicense"
    if change == "file":
        headers["License-File"] = "OTHER"
    if change == "conflict":
        headers["License"] = "other"
    data = "".join(f"{k}: {v}\n" for k, v in headers.items())
    if change == "duplicate":
        data += "License-File: LICENSE\n"
    license_bytes = (packages.ROOT / "LICENSE").read_bytes()
    members = {"LICENSE": license_bytes}
    if change != "missing":
        members["PKG-INFO"] = (data + "\n").encode()
    with tarfile.open(target, "w:gz") as archive:
        for path, content in members.items():
            info = tarfile.TarInfo(name + "/" + path)
            info.size = len(content)
            archive.addfile(info, BytesIO(content))
    tree = {"LICENSE": sha256(license_bytes).hexdigest()}
    if change == "valid":
        assert packages.source(target, tree) == sha256(target.read_bytes()).hexdigest()
    else:
        with pytest.raises(ValueError):
            packages.source(target, tree)
