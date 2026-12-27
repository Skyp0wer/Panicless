"""Adapter for the two demo accounts. The evidence comes only from the HTTP tests."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from xml.etree import ElementTree as ET

from pydantic import Field

from panicless.activity import Activity, Window
from panicless.controls import Receipts, Signals
from panicless.history import check_release
from panicless.models import Decision, Profile, Project, Record, Release
from panicless.output import publish

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKAGE = ROOT / "packages/export-access/package.json"
CASES = {"viewer": "without_permission", "manager": "with_permission"}
BUILDS = {"A": 183, "B": 184, "C": 185}
type Build = Literal["A", "B", "C"]


class DecisionRecord(Record):
    id: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
    role: Literal["viewer", "manager"]
    decision: Decision


class Audit(DecisionRecord):
    build: Build
    ingress: Profile


class Check(DecisionRecord):
    status: Literal[200, 403]
    audit: Audit


class Result(Record):
    build: Build
    ingress: Profile
    checks: list[Check]
    signals: Signals | None = None

    @property
    def exit_code(self) -> int:
        return int([c.decision for c in self.checks] != ["deny", "allow"])


def parse_result(build: str, ingress: str, code: int, output: str) -> Result:
    result = Result.model_validate_json(output)
    if (
        (result.build, result.ingress, result.exit_code) != (build, ingress, code)
        or [c.role for c in result.checks] != list(CASES)
        or len({c.id for c in result.checks}) != len(CASES)
    ):
        raise ValueError("Unexpected deployment or check result")
    for c in result.checks:
        if c.audit != Audit(
            build=build, ingress=ingress, id=c.id, role=c.role, decision=c.decision
        ):
            raise ValueError("Audit mismatch")
        if (c.status == 200) != (c.decision == "allow"):
            raise ValueError("HTTP mismatch")
    return result


def write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _emit(folder: Path, project: Project, release: Release, checks: list[Check], run: str):
    """Emit the normal Panicless contract, including failures, for the delivered subset."""
    folder.mkdir()
    write_json(folder / "release.json", release.model_dump())
    suites = {}
    with (folder / "checks.jsonl").open("w", encoding="utf-8") as events:
        for c in checks:
            ingress = c.audit.ingress
            case = CASES[c.role]
            test_id = project.tests[case]
            failed = (c.decision == "allow") != (c.role == "manager")
            suite = suites.setdefault(ingress, ET.Element("testsuite", name=ingress))
            testcase = ET.SubElement(suite, "testcase", name=test_id)
            if failed:
                ET.SubElement(testcase, "failure", message="Unexpected export decision")
            event = {
                "specversion": "1.0",
                "source": project.source,
                "id": c.id,
                "time": datetime.now(UTC).isoformat(),
                "datacontenttype": "application/json",
                "type": "org.example.panicless.check.observed.v1",
                "data": {
                    "project": project.project,
                    "environment": project.environment,
                    "deployment": release.deployment,
                    "build": release.build,
                    "package": project.package,
                    "binding_revision": project.binding_revision,
                    "requirement": project.requirement,
                    "ingress": ingress,
                    "run_id": run,
                    "attempt": 1,
                    "subject": "authenticated",
                    "case": case,
                    "test_id": test_id,
                    "outcome": "failed" if failed else "passed",
                    "observed_decision": c.decision,
                    "evidence_ref": f"myshop:audit:{c.id}",
                },
            }
            print(json.dumps(event), file=events)
    for ingress, suite in suites.items():
        ET.ElementTree(suite).write(folder / f"junit-{ingress}.xml", encoding="utf-8")


def import_release(
    base: Path,
    build: str,
    results: list[Result],
    *,
    demo: bool,
    defense: bool = False,
    in_process: bool = False,
    activity: dict[Profile, Window] | None = None,
    controls: dict[Profile, list[dict]] | None = None,
    profiles: list[Profile] | None = None,
) -> dict:
    profiles = profiles or (["web", "onion"] if demo else ["web"])
    present = [r.ingress for r in results]
    if (
        len(set(present)) != len(results)
        or not set(present) <= set(profiles)
        or any(r.build != build for r in results)
    ):
        raise ValueError("Inconsistent HTTP test run")
    project = Project.model_validate_json((HERE.parent / "project.json").read_bytes())
    project.profiles = profiles
    project.environment = "docker-lab" if demo else "docker-" + "-".join(profiles)
    if defense:
        if demo or profiles != ["web"]:
            raise ValueError("The isolated defense test uses only web")
        project.environment = "docker-defense"
    route = {"web": "local-http", "onion": "isolated-tor"}
    if demo:
        route["onion"] = "simulation"
        if build != "C":
            route["web"] = "simulation"
    if not demo and not defense:
        project.policy_id = "shop-safety"
        policy = ROOT / "packages/shop-safety/package.json"
        (base / "policy.json").write_bytes(policy.read_bytes())
    project.source = "urn:example:myshop:docker"
    if in_process:
        if not demo or defense or controls:
            raise ValueError("An in-process check cannot attest to a proxy or a route")
        project.source = "urn:example:myshop:asgi"
        project.environment = "asgi-lab"
        route = dict.fromkeys(profiles, "simulation")
    write_json(base / "project.json", project.model_dump())
    seq = BUILDS[build]
    release = Release(
        project=project.project,
        environment=project.environment,
        profiles=profiles,
        build=f"build-{seq}",
        deployment=f"release-{seq}",
        sequence=seq,
        state="completed",
        transport={p: route[p] if p in present else "unavailable" for p in profiles},
    )
    folder = base / build
    checks = [c for result in results for c in result.checks]
    # Simulate delivery loss only. The original measurements remain in the audit file.
    delayed = [
        c
        for c in checks
        if demo and build in ("B", "C") and c.audit.ingress == "onion" and c.role == "manager"
    ]
    run = f"myshop-{base.name}-{build}"
    _emit(folder, project, release, [c for c in checks if c not in delayed], run)
    (folder / "audit.jsonl").write_text(
        "".join(c.audit.model_dump_json() + "\n" for c in checks), encoding="utf-8"
    )
    status = dict.fromkeys(profiles, 2)
    status.update({r.ingress: r.exit_code for r in results})
    write_json(
        folder / "http.json",
        {
            "build": build,
            "app_exit": status,
            "onion_simulated": demo,
            "requests": [
                c.model_dump(exclude={"audit"}) | {"ingress": c.audit.ingress} for c in checks
            ],
        },
    )

    signals = {r.ingress: r.signals for r in results if r.signals}
    if project.policy_id and signals:
        received = Receipts(
            project=project.project,
            environment=project.environment,
            deployment=release.deployment,
            build=release.build,
            profiles=signals,
        )
        write_json(folder / "signals.json", received.model_dump())

    if activity:
        window = Activity(
            project=project.project,
            environment=project.environment,
            deployment=release.deployment,
            build=release.build,
            profiles=activity,
        )
        write_json(folder / "activity.json", window.model_dump())

    for ingress, series in (controls or {}).items():
        write_json(
            folder / ("waf.json" if ingress == "web" else f"waf-{ingress}.json"),
            {
                "project": project.project,
                "environment": project.environment,
                "deployment": release.deployment,
                "build": release.build,
                "ingress": ingress,
                "engine": "modsecurity-crs",
                "version": "4.32.0",
                "controls": series,
            },
        )

    def ingest(directory: Path) -> dict:
        report = check_release(
            project=base / "project.json", package=PACKAGE, release=directory, state=base / "state"
        )
        publish(directory, report)
        return report

    summary = {"app_exit": max(status.values()), "report": ingest(folder)}
    if demo and build == "B":
        for previous in (folder, base / "A"):
            replay = check_release(
                project=base / "project.json",
                package=PACKAGE,
                release=previous,
                state=base / "state",
            )
            if replay != summary["report"]:
                raise ValueError("Replay changed deployment B")
    if delayed and build == "C":
        _emit(base / "C-late", project, release, delayed, run)
        summary["complete"] = ingest(base / "C-late")
    return summary


def verify_demo(actual: dict) -> None:
    a, b, c = [actual[build]["report"] for build in "ABC"]
    full = actual["C"]["complete"]
    counts = [(r["passed"], r["violations"], r["missing"]) for r in (a, b, c, full)]
    if (
        counts != [(4, 0, 0), (2, 1, 1), (3, 0, 1), (4, 0, 0)]
        or [actual[k]["app_exit"] for k in "ABC"] != [0, 1, 0]
        or a["episodes"]
        or len(b["episodes"]) != 1
        or b["episodes"][0]["ingress"] != "web"
        or b["episodes"][0]["case"] != "without_permission"
        or b["episodes"][0]["closed_in"] is not None
        or c["episodes"] != [b["episodes"][0] | {"closed_in": c["deployment"]}]
        or full["episodes"] != c["episodes"]
        or full["revision"] != 2
    ):
        raise ValueError("Unexpected history of MyShop deployments")
