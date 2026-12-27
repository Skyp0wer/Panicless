"""Reproduce the local release checks. No target arguments, notifications or public Tor."""

import argparse
import json
import sqlite3
import subprocess
import sys
import tomllib
from contextlib import closing, nullcontext
from datetime import UTC, datetime
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from defusedxml.ElementTree import parse

from bench.rhythm import replay
from panicless.catalog import listing
from panicless.history import check_release
from panicless.output import publish

from . import rehearsal, showcase, source_identity
from .myshop.live import isolated
from .myshop.live.__main__ import run
from .myshop.live.gateway import compose, matching_records
from .myshop.live.runner import PACKAGE, ROOT, write_json


def tests(base: Path) -> dict:
    """Retain test IDs only, excluding any raw JUnit properties, output or diagnostics."""
    with TemporaryDirectory() as work:
        xml = Path(work) / "tests.xml"
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "-q",
                "--tb=short",
                "-p",
                "no:cacheprovider",
                f"--junitxml={xml}",
            ],
            cwd=ROOT,
            check=True,
            timeout=300,
        )
        cases = parse(xml, forbid_dtd=True).findall(".//testcase")
    names = [f"{c.attrib['classname']}.{c.attrib['name']}" for c in cases]
    matrix = [name for name in names if ".test_portability.test_export_access[" in name]
    if len(set(matrix)) != 36 or any(len(c) for c in cases):
        raise ValueError("Missing tests or skipped outcomes")
    write_json(base / "tests.json", {"passed": names, "portability": matrix})
    return {"passed": len(names), "portability": len(matrix)}


def examples(base: Path) -> list[dict]:
    history = []
    baseline = json.loads((ROOT / "tests/expected/myshop-B.json").read_bytes())
    for project, releases in (
        ("myshop", ["A", "B", "B", "A", "C", "C-late"]),
        ("booking", ["A", "B"]),
    ):
        source = ROOT / "examples" / project
        output = base / "files" / project
        b = None
        for index, name in enumerate(releases):
            result = check_release(
                project=source / "project.json",
                package=PACKAGE,
                release=source / name,
                state=output / "state",
            )
            if index == 1:
                b = result
                if project == "myshop" and {k: b[k] for k in baseline} != baseline:
                    raise ValueError("Mismatch with the independent B snapshot")
            if index in (2, 3):
                if result != b:
                    raise ValueError("Replay changed report B")
            else:
                publish(output / name, result)
            if project == "myshop":
                fields = ("deployment", "revision", "passed", "violations", "missing")
                history.append({"input": name, **{k: result[k] for k in fields}})
    return history


def host_check() -> dict:
    """Confirm that the published listener serves the same deny policy as the internal test."""

    def output(*args):
        process = compose(*args)
        if process.returncode:
            raise ValueError("Cannot verify Compose service")
        return process.stdout.strip()

    def counter():
        return int(
            output(
                "exec",
                "-T",
                "shop",
                "python",
                "-c",
                "from control import received; print(len(received()))",
            )
        )

    bound = isolated.port("waf", output("port", "waf", "8080"))
    op = uuid4().hex
    before = counter()
    with closing(HTTPConnection("127.0.0.1", bound, timeout=5)) as client:
        client.request("GET", "/api/control", headers={"X-Panicless-Operation": op})
        response = client.getresponse()
        response.read(4096)
        if (
            response.status != 403
            or response.headers.get("X-Panicless-Proxy") != "modsecurity-crs/4.32.0"
            or response.headers.get("X-Panicless-Blocked-Operation") != op
            or "X-Decision" in response.headers
            or "X-Evidence-ID" in response.headers
        ):
            raise ValueError("Unexpected proxy response")
    after = counter()
    log = output("exec", "-T", "waf", "tail", "-n", "32", "/tmp/shop-controls.jsonl")
    row = matching_records({op}, log).get(op)
    if (
        before != after
        or not row
        or row.policy != "shop-control-v1"
        or row.status != 403
        or row.decision != "deny"
        or row.upstream
    ):
        raise ValueError("Missing proxy-only denial")
    return {**row.model_dump(), "before": before, "after": after}


def measurements(base, lab):
    from bench import traffic

    perf = base / "performance"
    perf.mkdir(mode=0o700)
    result = isolated.run(
        [
            "docker",
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "--cpus=2",
            "--memory=2g",
            "--memory-swap=2g",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            lab.tag("measure"),
        ],
        timeout=350,
    )
    data = json.loads(result.stdout)
    write_json(perf / "bench-report.json", data)
    resources = data["environment"]
    quota, period = map(int, resources["cpu.max"].split())
    if (
        quota != 2 * period
        or int(resources["memory.max"]) != 2**31
        or len(data["runs"]) != 5
        or not data["within_10s"]
        or not all(
            0 < r["seconds"] <= 10 and r["unique_passed"] == 1000 and not r["missing"]
            for r in data["runs"]
        )
    ):
        raise ValueError("Invalid resource limits or report")
    if traffic.main(directory=perf / "catalog"):
        raise ValueError("Performance protocol did not pass")
    read = json.loads((perf / "catalog/traffic.json").read_bytes())
    return dict(
        cpu=2,
        bytes=2**31,
        seconds=[r["seconds"] for r in data["runs"]],
        peak=int(resources["memory.peak"]),
        responses=read["responses"],
        received=read["received"],
        median_p95_ms=read["median_p95_ms"],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Локальный протокол приёмки Panicless")
    parser.add_argument("--docker", action="store_true", help="Проверить запущенный MyShop и WAF")
    parser.add_argument("--tor", action="store_true", help="Включить Docker и изолированный Tor")
    parser.add_argument(
        "--isolated", action="store_true", help="Собрать и удалить отдельный магазин"
    )
    parser.add_argument("--measure", action="store_true", help="Замеры M11 на отдельном магазине")
    options = parser.parse_args()
    separate = options.isolated or options.measure
    web = options.docker or options.tor or separate
    now = datetime.now(UTC)
    base = ROOT / "reports" / "acceptance" / (now.strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8])
    print(f"Протокол: {base}", flush=True)
    info = {
        "at": now.isoformat(),
        "version": tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"],
        "package_sha256": sha256(PACKAGE.read_bytes()).hexdigest(),
        "live": {},
        "exit": 2,
        "stage": "подготовка",
    }

    def stage(name):
        info["stage"] = name
        print(f"Приёмка · {name}", flush=True)

    def outcome():
        failures = [mode for mode, code in info["live"].items() if code]
        return "не прошли " + ", ".join(failures) if failures else "завершено"

    # Report only fixed step names. Never copy a Docker log or test output into evidence.
    try:
        base.mkdir(mode=0o700, parents=True)
        info["source_sha256"] = source_identity.identity()
        stage("тесты")
        info["tests"] = tests(base)
        info["tests_sha256"] = sha256((base / "tests.json").read_bytes()).hexdigest()
        stage("повтор выпусков из файлов")
        info["catalog"] = listing()
        info["temporal_replay"] = [replay(ingress) for ingress in ("web", "onion")]
        info["replay"] = examples(base)
        if web:
            runtime = (
                isolated.disposable(tor=options.tor, measure=options.measure)
                if separate
                else nullcontext()
            )
            info["isolated"] = separate
            stage("запуск отдельного магазина" if separate else "подключение учебного магазина")
            with runtime as lab:
                stage("контроль WAF на порту хоста")
                info["loopback"] = host_check()
                stage("панель и локальная модель")
                info["workspace"] = rehearsal.run()
                modes = ("check", "demo", "defense", "traffic-test", "traffic") + (
                    ("onion", "both", "traffic-onion") if options.tor else ()
                )
                for mode in modes:
                    stage(mode)
                    code = run(mode, base / mode)
                    info["live"][mode] = code
                    if code:
                        print(
                            f"Проверка {mode} не пройдена · код {code}", file=sys.stderr, flush=True
                        )
                if options.measure:
                    stage("замеры с ограничениями ресурсов")
                    info["performance"] = measurements(base, lab)
                if separate:
                    stage("остановка отдельного магазина")
        status = max(info["live"].values(), default=0)
        if not status:
            stage("сборка сводки")
            info["dashboard"] = showcase.build(base, web=web, tor=options.tor)
        stage("повторная сверка исходников")
        if info["source_sha256"] != source_identity.identity():
            raise ValueError("Source changed during acceptance")
        info["exit"] = status
        stage(outcome())
    except (
        OSError,
        ValueError,
        KeyError,
        sqlite3.Error,
        HTTPException,
        subprocess.SubprocessError,
    ):
        print(f"Приёмка остановлена на этапе «{info['stage']}».", file=sys.stderr)
        if any(info["live"].values()):
            print(f"До остановки {outcome()}.", file=sys.stderr)
    if base.is_dir():
        write_json(base / "acceptance.json", info)
    return info["exit"]


if __name__ == "__main__":
    sys.exit(main())
