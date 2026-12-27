"""Anonymous manual checks. A template with missing answers never counts as a pass."""

import argparse
import json
import sys
import tomllib
from datetime import date
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

from pydantic import Field

from panicless.inputs import read_input, unique_json
from panicless.models import Record
from panicless.stack.settings import encode, fingerprint, save_file

from .acceptance import examples

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
type Digest = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
type Date = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]
type Tool = Annotated[str, Field(pattern=r"^[0-9]+(?:\.[0-9]+){1,3}$")]
SCENARIOS = ("myshop", "booking")
ANSWERS = ("release", "role_and_ingress", "missing", "source")


def occurred(day):
    if date.fromisoformat(day) > date.today():
        raise ValueError("A future attempt is not evidence")


class Reading(Record):
    attempt: int = Field(ge=1, le=3)
    sample: int = Field(ge=1, le=2)
    seconds: float = Field(gt=0, le=3600, allow_inf_nan=False)
    release: bool
    role_and_ingress: bool
    missing: bool
    source: bool
    assumed_success: bool

    @property
    def passed(self):
        return (
            self.seconds <= 60
            and all(getattr(self, k) for k in ANSWERS)
            and not self.assumed_success
        )


class Group(Record):
    kind: Literal["panicless.phone.v1"]
    tested: Date
    reports: Digest
    independent_phone_readers: bool
    trials: list[Reading] = Field(min_length=3, max_length=3)

    def evaluate(self, expected):
        occurred(self.tested)
        if self.reports != expected or {r.attempt for r in self.trials} != {1, 2, 3}:
            raise ValueError("Wrong set of phone trials")
        qualified = sum(r.passed for r in self.trials)
        mistaken = sum(r.assumed_success for r in self.trials)
        return dict(
            check="M12",
            tested=self.tested,
            reports=self.reports,
            passed=self.independent_phone_readers
            and qualified >= 2
            and not mistaken
            and {r.sample for r in self.trials} == {1, 2},
            qualified=qualified,
            assumed_success=mistaken,
            seconds=[r.seconds for r in sorted(self.trials, key=lambda r: r.attempt)],
        )


class Install(Record):
    kind: Literal["panicless.install.v1"]
    tested: Date
    archive: Digest
    independent_developer: bool
    clean_environment: bool
    without_hints: bool
    os: Literal["linux", "macos"]
    architecture: Literal["x86_64", "arm64", "aarch64"]
    python: Tool
    uv: Tool
    docker: Tool
    compose: Tool
    warm_cache: bool
    seconds: float = Field(gt=0, le=86400, allow_inf_nan=False)
    step: Literal["install", "init", "up", "doctor", "check", "demo", "done"]
    doctor: int = Field(ge=0, le=255)
    check: int = Field(ge=0, le=255)
    demo: int = Field(ge=0, le=255)

    def evaluate(self, expected):
        occurred(self.tested)
        if self.archive != expected:
            raise ValueError("Different source archive")
        ready = (
            self.independent_developer
            and self.clean_environment
            and self.without_hints
            and tuple(map(int, self.python.split(".")[:2])) >= (3, 12)
            and tuple(map(int, self.compose.split(".")[:2])) >= (2, 20)
            and int(self.docker.split(".")[0]) >= 28
            and self.step == "done"
            and self.doctor == self.check == self.demo == 0
        )
        return dict(
            check="M11-install",
            tested=self.tested,
            archive=self.archive,
            passed=ready,
            seconds=self.seconds,
            step=self.step,
        )


def materials():
    card = (ROOT / "docs/READING.md").read_text().split("## Карточка участника\n", 1)[1]
    result = {"Задание.txt": card.split("## Для организатора", 1)[0].strip().encode() + b"\n"}
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        examples(base)
        for i, scenario in enumerate(SCENARIOS, 1):
            result[f"{i}.html"] = (base / "files" / scenario / "B/report.html").read_bytes()
    identity = fingerprint({name: sha256(raw).hexdigest() for name, raw in result.items()})
    return result, identity


def archive_id(path):
    if not path or path.name != f"panicless_release_core-{VERSION}.tar.gz":
        raise ValueError("Expected this version's source archive")
    return sha256(read_input(path, 64 * 1024 * 1024)).hexdigest()


def prepare(directory: Path, archive=None):
    files, identity = materials()
    trials = [
        dict.fromkeys(Reading.model_fields) | dict(attempt=n, sample=sample)
        for n, sample in enumerate((1, 2, 1), 1)
    ]
    group = dict.fromkeys(Group.model_fields) | dict(
        kind="panicless.phone.v1", reports=identity, trials=trials
    )
    forms = {"phone.json": group}
    if archive:
        forms["install.json"] = dict.fromkeys(Install.model_fields) | dict(
            kind="panicless.install.v1", archive=archive_id(archive)
        )
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    save_file(directory / "Организатор.md", (ROOT / "docs/READING.md").read_bytes(), create=True)
    for name, value in forms.items():
        save_file(directory / name, encode(value), create=True)
    for i in ("1", "2"):
        sample = directory / i
        sample.mkdir(mode=0o700)
        for name in ("Задание.txt", i + ".html"):
            save_file(sample / name, files[name], create=True)
    return dict(prepared=True, reports=identity, forms=list(forms))


def check(form, archive=None):
    raw = read_input(form, 16384)
    data = unique_json(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected completed form")
    if data.get("kind") == "panicless.phone.v1":
        row = Group.model_validate(data).evaluate(materials()[1])
    else:
        row = Install.model_validate(data).evaluate(archive_id(archive))
    return dict(row, form_sha256=sha256(raw).hexdigest())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    steps = parser.add_mutually_exclusive_group(required=True)
    steps.add_argument("--out", type=Path, help="Новая папка с материалами и пустыми формами")
    steps.add_argument("--check", type=Path, help="Заполненная форма")
    parser.add_argument("--archive", type=Path, help="Исходный архив для M11")
    args = parser.parse_args(argv)
    try:
        result = prepare(args.out, args.archive) if args.out else check(args.check, args.archive)
    except (ValueError, OSError, KeyError, IndexError):
        print("Проверьте комплект, поля формы и версию архива.", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0 if args.out or result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
