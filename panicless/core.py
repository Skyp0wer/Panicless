"""One interpretation of access evidence for both comparison and persistent imports."""

from dataclasses import dataclass
from pathlib import Path

from .controls import Controls
from .inputs import CONFIG_LIMIT, event_lines, present, read_input, unique_json
from .junit import Outcome, read_junit
from .models import Case, Decision, Event, Observation, Package, Profile, Project, Release

type Slot = tuple[Profile, str]


@dataclass(frozen=True)
class Result:
    status: str
    decision: Decision | None
    evidence: str | None


@dataclass(frozen=True)
class Policy:
    project: Project
    package: Package
    expected: dict[Slot, Case]
    controls: Controls | None = None


def load_policy(project: Path, package: Path) -> Policy:
    config = Project.model_validate(unique_json(read_input(project, CONFIG_LIMIT)))
    rules = Package.model_validate(unique_json(read_input(package, CONFIG_LIMIT)))
    expected = expected_cases(config, rules)
    controls = (
        Controls.load(project.with_name("policy.json"), config.policy_id, config.profiles)
        if config.policy_id
        else None
    )
    return Policy(config, rules, expected, controls)


def expected_cases(config: Project, rules: Package) -> dict[Slot, Case]:
    requirement = rules.requirements[0]
    cases = requirement.cases
    case_ids = {case.id for case in cases}
    if (
        f"{rules.id}@{rules.version}" != config.package
        or requirement.id != config.requirement
        or not set(config.profiles).issubset(rules.profiles)
        or case_ids != config.tests.keys()
        or len(set(config.tests.values())) != len(cases)
    ):
        raise ValueError("Несовместимый пакет или неполная привязка тестов")
    return {(profile, case.id): case for profile in config.profiles for case in cases}


def event_matches(event: Event, policy: Policy, release: Release) -> bool:
    data = event.data
    project = policy.project
    return (
        event.source == project.source
        and data.project == release.project
        and data.environment == release.environment
        and data.deployment == release.deployment
        and data.build == release.build
        and data.package == project.package
        and data.binding_revision == project.binding_revision
        and data.requirement == project.requirement
        and (data.ingress, data.case) in policy.expected
        and data.test_id == project.tests[data.case]
    )


def _evaluate(expected: Decision, observation: Observation | None, junit: Outcome | None) -> Result:
    # XML describes test execution only. It never grants or denies access.
    if observation is None:
        status = "check_error" if junit == "error" else "insufficient_data"
        return Result(status, None, None)
    ref = observation.evidence_ref
    if observation.outcome == "error":
        return Result("check_error", None, ref)
    decision = observation.observed_decision
    if observation.outcome == "skipped" or decision is None:
        return Result("insufficient_data", None, ref)
    if decision != expected:
        return Result("violation", decision, ref)
    if observation.outcome == "failed" or junit in ("error", "failed", "skipped"):
        return Result("check_error", None, ref)
    return Result("passed", decision, ref)


@dataclass
class Batch:
    release: Release
    events: dict[Slot, Event]
    junit: dict[Slot, Outcome]

    def checks(self, policy: Policy) -> list[dict]:
        # Run after merging any late data, including rows from previous processes.
        attempts = {}
        for event in self.events.values():
            data = event.data
            attempt = data.run_id, data.attempt
            if attempts.setdefault(data.ingress, attempt) != attempt:
                raise ValueError("Разные запуски или попытки в пределах одного входа")

        rows = []
        # Absence is visible because the configured slots determine the row count.
        for slot, case in policy.expected.items():
            event = self.events.get(slot)
            data = event.data if event else None
            xml = self.junit.get(slot)
            result = _evaluate(case.expected, data, xml)
            row = {
                "ingress": slot[0],
                "case": case.id,
                "test_id": policy.project.tests[case.id],
                "status": result.status,
                "expected_decision": case.expected,
                "observed_decision": result.decision,
                "outcome": data.outcome if data else xml,
            }
            if result.evidence:
                row["evidence_ref"] = result.evidence
            if xml:
                row["junit_outcome"] = xml
            rows.append(row)
        return rows


def read_batch(directory: Path, policy: Policy) -> Batch:
    project = policy.project
    release = Release.model_validate(unique_json(read_input(directory / "release.json")))
    if (
        release.project != project.project
        or release.environment != project.environment
        or set(release.profiles) != set(project.profiles)
        or not release.transport.keys() <= set(project.profiles)
    ):
        raise ValueError("Манифест выпуска не соответствует проекту")

    batch = Batch(release, {}, {})
    for path in directory.glob("junit-*.xml"):
        if path.name not in {f"junit-{profile}.xml" for profile in project.profiles}:
            raise ValueError("JUnit для незаявленного входа")
    for profile in project.profiles:
        path = directory / f"junit-{profile}.xml"
        if present(path):
            outcomes = read_junit(path, set(project.tests.values()))
            for case, test_id in project.tests.items():
                if test_id in outcomes:
                    batch.junit[profile, case] = outcomes[test_id]

    path = directory / "checks.jsonl"
    if not present(path):
        return batch
    seen: dict[tuple[Profile, str], Event] = {}
    for line_num, line in enumerate(event_lines(path), 1):
        unique_json(line)
        # Keep Pydantic's JSON date handling for the strictly typed timestamp.
        event = Event.model_validate_json(line)
        data = event.data
        slot = data.ingress, data.case
        if not event_matches(event, policy, release):
            raise ValueError(f"Событие вне области проверки, строка {line_num}")

        key = data.ingress, event.id
        if key in seen:
            if seen[key] != event:
                raise ValueError(f"Конфликт идентификаторов событий, строка {line_num}")
            continue
        if slot in batch.events:
            raise ValueError(f"Неоднозначный результат одной проверки, строка {line_num}")
        seen[key] = event
        batch.events[slot] = event
    return batch


def summarize(policy: Policy, release: Release, checks: list[dict], previous: dict | None) -> dict:
    baseline = {(r["ingress"], r["case"]): r for r in previous["checks"]} if previous else {}
    changes = []
    for row in checks:
        old = baseline.get((row["ingress"], row["case"]))
        if old and all(
            row[k] == old[k] for k in ("status", "expected_decision", "observed_decision")
        ):
            continue
        if not old and row["status"] == "passed":
            continue
        changes.append(
            {
                k: row[k]
                for k in (
                    "ingress",
                    "test_id",
                    "status",
                    "expected_decision",
                    "observed_decision",
                    "evidence_ref",
                )
                if k in row
            }
        )

    passed = sum(r["status"] == "passed" for r in checks)
    violations = sum(r["status"] == "violation" for r in checks)
    return {
        "project": release.project,
        "environment": release.environment,
        "deployment": release.deployment,
        "build": release.build,
        "previous_build": previous["build"] if previous else None,
        "package": policy.project.package,
        "binding_revision": policy.project.binding_revision,
        "expected": len(checks),
        "observed": passed + violations,
        "passed": passed,
        "violations": violations,
        "missing": len(checks) - passed - violations,
        "changes": changes,
    }


def compare_releases(*, project: Path, package: Path, previous: Path, current: Path) -> dict:
    """Compare two release directories without creating persistent state."""
    policy = load_policy(project, package)
    before, after = read_batch(previous, policy), read_batch(current, policy)
    if (
        before.release.sequence >= after.release.sequence
        or before.release.deployment == after.release.deployment
    ):
        raise ValueError("Ожидаются два разных выпуска в порядке развёртывания")
    prior_ids = {(e.data.ingress, e.id) for e in before.events.values()}
    if any((e.data.ingress, e.id) in prior_ids for e in after.events.values()):
        raise ValueError("Один идентификатор события у разных выпусков")
    baseline = {"build": before.release.build, "checks": before.checks(policy)}
    return summarize(policy, after.release, after.checks(policy), baseline)
