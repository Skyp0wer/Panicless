"""M11. Time the real CLI and fresh SQLite history after preparing each fixture."""

import json
import platform
import resource
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

SHOP = Path("examples/myshop")
EVENTS = 1000


def prepare(root, run):
    project = json.loads((SHOP / "project.json").read_bytes())
    release = json.loads((SHOP / "A/release.json").read_bytes())
    package = json.loads(Path("packages/export-access/package.json").read_bytes())
    project["profiles"] = release["profiles"] = ["web"]
    project["tests"] = {}
    base = package["requirements"][0].pop("cases")
    cases = package["requirements"][0]["cases"] = []
    seeds = {
        event["data"]["case"]: event
        for line in (SHOP / "A/checks.jsonl").read_bytes().splitlines()
        if (event := json.loads(line))["data"]["ingress"] == "web"
    }
    # The two distinct role tests of each pair occupy separate expected slots.
    with (root / "checks.jsonl").open("w") as stream:
        for index in range(EVENTS // 2):
            for case in base:
                seed = seeds[case["id"]]
                slot = f"{case['id']}-{index}"
                test = f"{seed['data']['test_id']}.{index}"
                cases.append({**case, "id": slot})
                project["tests"][slot] = test
                event_id = f"{run}-{slot}"
                data = dict(
                    seed["data"],
                    case=slot,
                    test_id=test,
                    run_id=run,
                    evidence_ref=f"bench:{event_id}",
                )
                print(json.dumps({**seed, "id": event_id, "data": data}), file=stream)
    for name, body in (("project", project), ("release", release), ("package", package)):
        (root / f"{name}.json").write_text(json.dumps(body))


def measure(run):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        prepare(root, run)
        cmd = [
            sys.executable,
            "-B",
            "-m",
            "panicless",
            "check",
            "--project",
            root,
            "--package",
            root / "package.json",
            "--release",
            root,
            "--state",
            root / "state",
            "--out",
            root / "out",
        ]
        cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = perf_counter()
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, timeout=60)
        elapsed = perf_counter() - start
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        report = json.loads((root / "out/report.json").read_bytes())
        refs = {row["evidence_ref"] for row in report["checks"]}
        if not (report["expected"] == report["passed"] == len(refs) == EVENTS):
            raise RuntimeError("Unexpected coverage or repeated evidence")
        return {
            "seconds": elapsed,
            "cpu_seconds": usage.ru_utime + usage.ru_stime - cpu.ru_utime - cpu.ru_stime,
            "unique_passed": len(refs),
            "missing": report["missing"],
            "output_bytes": sum(p.stat().st_size for p in (root / "out").iterdir()),
            "sqlite_bytes": (root / "state/panicless.sqlite3").stat().st_size,
        }


def environment():
    info = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "at": datetime.now(UTC).isoformat(),
    }
    for key in ("cpu.max", "memory.max", "memory.peak"):
        path = Path("/sys/fs/cgroup") / key
        if path.is_file():
            info[key] = path.read_text().strip()
    return info


if __name__ == "__main__":
    warmup = measure("warmup")
    runs = [measure(f"measurement-{n}") for n in range(5)]
    passed = all(row["seconds"] <= 10 for row in runs)
    print(
        json.dumps(
            {"environment": environment(), "warmup": warmup, "runs": runs, "within_10s": passed},
            indent=2,
        )
    )
    sys.exit(0 if passed else 1)
