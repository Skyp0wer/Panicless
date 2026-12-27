"""The local deployment inbox contains only checked, non-executable evidence."""

import re
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Self
from xml.etree import ElementTree as ET

from pydantic import Field, model_validator

from ..activity import Activity, Window, read_activity
from ..catalog import bundled
from ..controls import Controls, Receipts, Signals, read_signals
from ..core import load_policy, read_batch
from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..junit import Outcome
from ..models import Event, Profile, Project, Record, Release
from ..waf import WafEvidence, read_waf
from .settings import Installation, SetupError, Site, encode, fingerprint, private_dir, save_file

TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
KEY = re.compile(r"[0-9]{19}-[a-f0-9]{64}\.json")
PACKAGE = bundled("export-access")
TAGS = {"skipped": "skipped", "failed": "failure", "error": "error"}


class Cycle(Record):
    deployment: str = Field(pattern="^" + TOKEN.pattern + "$")
    build: str = Field(pattern="^" + TOKEN.pattern + "$")
    sequence: int = Field(gt=0, lt=2**63)
    binding: str = Field(pattern=r"^[a-f0-9]{64}$")


class Job(Record):
    project: Project
    release: Release
    origin: str = Field(pattern=r"^[a-f0-9]{64}$")
    demo: bool = False
    events: list[Event] = Field(default_factory=list, max_length=4)
    junit: dict[Profile, dict[str, Outcome]] = Field(default_factory=dict, max_length=2)
    waf: dict[Profile, WafEvidence] = Field(default_factory=dict, max_length=2)
    activity: dict[Profile, Window] = Field(default_factory=dict, max_length=2)
    controls: Controls | None = None
    signals: dict[Profile, Signals] = Field(default_factory=dict, max_length=2)

    @property
    def cycle(self):
        return Cycle(
            deployment=self.release.deployment,
            build=self.release.build,
            sequence=self.release.sequence,
            binding=fingerprint(
                [
                    self.origin,
                    self.project.model_dump(),
                    self.controls.digest if self.controls else None,
                ]
            ),
        )

    def name(self):
        return (
            f"{self.release.sequence:019d}-" + fingerprint(self.model_dump(mode="json")) + ".json"
        )

    @model_validator(mode="after")
    def consistent(self) -> Self:
        p, r = self.project, self.release
        if (
            p.project != r.project
            or p.environment != r.environment
            or set(p.profiles) != set(r.profiles)
            or not set(self.junit) <= set(p.profiles)
            or not set(self.waf) <= set(p.profiles)
            or not set(self.signals) <= set(p.profiles)
            or not set(self.activity) <= set(p.profiles)
            or p.policy_id != (self.controls.id if self.controls else None)
            or (self.signals and not self.controls)
            or any(not set(items) <= p.tests.keys() for items in self.junit.values())
        ):
            raise ValueError("Invalid job binding")
        tags = [r.deployment, r.build, *p.tests.values()]
        for event in self.events:
            tags.extend([event.id, event.data.run_id])
        if any(not TOKEN.fullmatch(t) for t in tags) or not re.fullmatch(
            r"urn:[a-zA-Z0-9_.:-]{1,140}", p.source
        ):
            raise ValueError("Expected local opaque names")
        return self

    def write(self, path: Path):
        save_file(path / "project.json", encode(self.project.model_dump()), create=True)
        save_file(path / "release.json", encode(self.release.model_dump()), create=True)
        lines = b"".join(event.model_dump_json().encode() + b"\n" for event in self.events)
        save_file(path / "checks.jsonl", lines, create=True)
        ids = {
            k: getattr(self.release, k) for k in ("project", "environment", "deployment", "build")
        }
        if self.controls:
            save_file(path / "policy.json", encode(self.controls.model_dump()), create=True)
        for key, model, values in (
            ("signals", Receipts, self.signals),
            ("activity", Activity, self.activity),
        ):
            if values:
                document = model(**ids, profiles=values)
                save_file(path / (key + ".json"), encode(document.model_dump()), create=True)
        for ingress, w in self.waf.items():
            save_file(path / ("waf-" + ingress + ".json"), encode(w.model_dump()), create=True)
        for ingress, items in self.junit.items():
            xml = ET.Element("testsuite")
            for case, status in items.items():
                item = ET.SubElement(xml, "testcase", name=self.project.tests[case])
                if status != "passed":
                    ET.SubElement(item, TAGS[status])
            save_file(path / ("junit-" + ingress + ".xml"), ET.tostring(xml), create=True)


def signature(c: Installation):
    return fingerprint([c.scope(i) for i in sorted(c.listeners)])


def demo_project(c: Installation) -> Project:
    return Project(
        project=c.project,
        environment=c.environment,
        source="urn:panicless:myshop:ci",
        profiles=sorted(c.listeners),
        package="example/export-access@0.1.0",
        binding_revision=1,
        requirement="export.restricted.v1",
        tests={
            "without_permission": "orders.export.viewer",
            "with_permission": "orders.export.manager",
        },
    )


def prepare(c: Installation, args) -> Job:
    if c.application.example:
        if (
            args.release
            or args.project_file
            or not args.sequence
            or not args.deployment
            or not args.build
        ):
            raise SetupError("Для MyShop укажите --sequence, --deployment и --build.")
        r = Release(
            project=c.project,
            environment=c.environment,
            profiles=sorted(c.listeners),
            sequence=args.sequence,
            deployment=args.deployment,
            build=args.build,
            state="completed",
            transport={k: ("local-http" if k == "web" else "unavailable") for k in c.listeners},
        )
        return Job(project=demo_project(c), release=r, origin=signature(c), demo=True)
    if (
        not args.release
        or not args.project_file
        or any((args.sequence is not None, args.deployment, args.build))
    ):
        raise SetupError("Для своего проекта передайте --project-file и --release из CI.")
    src = args.release
    if not src.is_dir() or src.is_symlink():
        raise ValueError("Expected release directory")
    policy = load_policy(args.project_file, PACKAGE)
    p = policy.project
    if (
        p.project != c.project
        or p.environment != c.environment
        or set(p.profiles) != set(c.listeners)
    ):
        raise SetupError("Сверьте проект, окружение, входы и пакет export-access.")
    batch = read_batch(src, policy)
    batch.checks(policy)
    junit = {}
    for (ingress, case), result in batch.junit.items():
        junit.setdefault(ingress, {})[case] = result
    return Job(
        project=p,
        release=batch.release,
        origin=signature(c),
        events=list(batch.events.values()),
        junit=junit,
        waf=read_waf(src, batch.release),
        activity=read_activity(src, batch.release),
        controls=policy.controls,
        signals=read_signals(src, batch.release, policy.controls),
    )


def enqueue(site: Site, job: Job) -> Path:
    pending = private_dir(site.data / "pending")
    packet = job.model_dump_json().encode()
    if len(packet) > CONFIG_LIMIT:
        raise ValueError("Too many fields")
    path = pending / job.name()
    if not present(path):
        save_file(path, packet, create=True)
    elif read_input(path, CONFIG_LIMIT) != packet:
        raise SetupError("Очередь содержит несовместимую запись.")
    return path


def read_job(site: Site, path: Path) -> Job:
    if not KEY.fullmatch(path.name):
        raise ValueError("Invalid queue entry")
    data = read_input(path, CONFIG_LIMIT)
    unique_json(data)
    job = Job.model_validate_json(data)
    c = site.config
    if (
        job.name() != path.name
        or job.origin != signature(c)
        or job.demo != bool(c.application.example)
        or job.release.project != c.project
        or job.release.environment != c.environment
        or set(job.release.profiles) != set(c.listeners)
        or (
            job.demo
            and (
                job.project != demo_project(c)
                or job.events
                or job.waf
                or job.junit
                or job.activity
                or job.signals
            )
        )
    ):
        raise ValueError("Invalid job or changed application")
    with TemporaryDirectory(dir=site.data) as directory:
        tmp = Path(directory)
        job.write(tmp)
        policy = load_policy(tmp / "project.json", PACKAGE)
        batch = read_batch(tmp, policy)
        batch.checks(policy)
        read_waf(tmp, batch.release)
        read_activity(tmp, batch.release)
        read_signals(tmp, batch.release, policy.controls)
    return job
