"""Run fixed local tests and export their reports for MyShop."""

import argparse
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from panicless.controls import gate

from . import isolated
from .defense.runner import run_defense
from .gateway import HERE, compose, measure_controls
from .private_lab import run_private_lab
from .runner import ROOT, import_release, parse_result, verify_demo, write_json
from .traffic.runner import run_traffic


def probe(build, ingress):
    if (build, ingress) == ("C", "web"):
        # Test the actual running container published to the owner's loopback port.
        # Run the checkout's fixed test even if the shop predates a new assertion.
        args = ["exec", "-T", "-e", "MYSHOP_HEADERS=1", "shop", "python", "-B", "-"]
        proc = compose(*args, stdin=(HERE / "check_shop.py").read_text(encoding="utf-8"))
    else:
        args = [
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "-e",
            f"MYSHOP_BUILD={build}",
            "-e",
            f"MYSHOP_INGRESS={ingress}",
            "lab",
        ]
        proc = compose(*args)
    return parse_result(build, ingress, proc.returncode, proc.stdout)


def main():
    parser = argparse.ArgumentParser(description="Проверка локального MyShop", allow_abbrev=False)
    parser.add_argument(
        "--isolated",
        action="store_true",
        help="Создать отдельный стенд на свободных портах и убрать после проверки",
    )
    parser.add_argument(
        "mode",
        choices=[
            "demo",
            "check",
            "defense",
            "onion",
            "both",
            "traffic",
            "traffic-test",
            "traffic-onion",
        ],
    )
    options = parser.parse_args()
    mode = options.mode
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    base = ROOT / "reports" / "myshop" / run_id
    if not options.isolated:
        return run(mode, base)
    return isolated.execute(lambda: run(mode, base), tor=mode in {"onion", "both", "traffic-onion"})


def run(mode: str, base: Path) -> int:
    if mode in ("traffic", "traffic-test"):
        return run_traffic(base, test=mode == "traffic-test")
    if mode == "defense":
        return run_defense(base)
    demo = mode == "demo"
    profiles = {
        "demo": ["web", "onion"],
        "check": ["web"],
        "onion": ["onion"],
        "traffic-onion": ["onion"],
        "both": ["web", "onion"],
    }[mode]
    print(f"Артефакты: {base}", flush=True)
    results = {}
    incomplete = False
    try:
        base.mkdir(mode=0o700, parents=True)
        for build in "ABC" if demo else "C":
            probes = []
            controls = {}
            for ingress in profiles:
                try:
                    if ingress == "onion" and not demo:
                        app, series = (
                            run_private_lab(streaming=base)
                            if mode == "traffic-onion"
                            else run_private_lab()
                        )
                        if mode == "traffic-onion" and not (base / "onion-traffic.json").is_file():
                            incomplete = True
                        probes.append(app)
                    else:
                        probes.append(probe(build, ingress))
                        if (build, ingress) != ("C", "web"):
                            continue
                        series = measure_controls()
                    if not series:
                        raise ValueError("No controls")
                    controls[ingress] = series
                except (ValueError, OSError, subprocess.TimeoutExpired):
                    incomplete = True
                    print(
                        f"{ingress} · Неполные данные. Сохраняю доступные результаты.",
                        file=sys.stderr,
                    )
            results[build] = item = import_release(
                base, build, probes, demo=demo, controls=controls, profiles=profiles
            )
            for ingress, series in controls.items():
                print(
                    f"WAF · {ingress} · "
                    + " → ".join(f"{r['status']} ({r['before']} → {r['after']})" for r in series)
                )
            for label, report in ((build, item["report"]), ("C-late", item.get("complete"))):
                if report:
                    print(
                        f"{label} · тесты={item['app_exit']} · успешно={report['passed']} "
                        f"· нарушений={report['violations']} · пропусков={report['missing']}",
                        flush=True,
                    )
        write_json(base / "summary.json", results)
        if incomplete:
            return 2
        if demo:
            verify_demo(results)
        # Demo validates a known negative control. A normal CI check preserves failure.
        if demo:
            return 0
        result = results["C"]
        decision = gate(result["report"])
        print(f"Дополнительные проверки · код {decision}", flush=True)
        return result["app_exit"] or decision
    except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired):
        print(
            "Проверка не завершена. Проверьте Docker, состояние shop и входные данные.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
