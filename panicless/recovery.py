"""Local backups for owner-controlled state. Never replace an existing destination."""

import re
import shutil
import sqlite3
from contextlib import ExitStack, closing
from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

from pydantic import Field

from .core import Policy, expected_cases, summarize
from .history import stored_batch
from .inputs import CONFIG_LIMIT, _regular, present, read_input, unique_json
from .models import Package, Project, Record, Release
from .stream.checkpoint import LIMIT, decode, owner
from .stream.monitor import Snapshot
from .workspace import check_schema, database, filename, has_table

# Old snapshots may contain an obsolete receipt database. Check its digest only.
LEGACY_RECEIPTS = "notifications.sqlite3"
DATABASES = {"panicless.sqlite3", LEGACY_RECEIPTS}
APP = r"app\.(web|onion)\.[a-f0-9]{64}"
TRAFFIC = re.compile(rf"traffic/({APP})/(profile|latest)\.json")
type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class Manifest(Record):
    format: Literal["panicless.backup.v1"]
    files: dict[str, Digest] = Field(min_length=1, max_length=4096)


def _target(source: Path, destination: Path):
    if (
        not source.is_dir()
        or source.is_symlink()
        or present(destination)
        or destination.resolve().is_relative_to(source.resolve())
    ):
        raise ValueError("Choose a new, separate destination")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)


def _digest(path: Path):
    with _regular(path, path.lstat().st_size) as stream:
        return file_digest(stream, "sha256").hexdigest()


def _policy(raw) -> Policy:
    pair = unique_json(raw) if isinstance(raw, str) else None
    if not isinstance(pair, list) or len(pair) != 2:
        raise ValueError("Missing stored policy")
    project, rules = Project.model_validate(pair[0]), Package.model_validate(pair[1])
    return Policy(project, rules, expected_cases(project, rules))


def _verify_reports(db: sqlite3.Connection):
    """Match every revision to its release and the latest one to the retained facts."""
    db.row_factory = sqlite3.Row
    # Foreign keys can be NULL even when SQLite reports no referential errors.
    for table in ("events", "junit", "reports"):
        if db.execute(f"SELECT 1 FROM {table} WHERE release_id IS NULL LIMIT 1").fetchone():
            raise ValueError("Missing release reference")
    rows = db.execute(
        """SELECT r.id, r.scope, s.policy, s.project, s.environment,
                  r.deployment, r.build, r.sequence
           FROM releases r LEFT JOIN scopes s ON s.id=r.scope ORDER BY r.scope, r.id"""
    )
    policy = scope = None
    for row in rows:
        if policy is None or row["scope"] != scope:
            policy, scope = _policy(row["policy"]), row["scope"]
        project = policy.project
        if row["project"] != project.project or row["environment"] != project.environment:
            raise ValueError("Policy does not belong to this scope")
        identity = {
            k: row[k] for k in ("project", "environment", "deployment", "build", "sequence")
        }
        release = Release(**identity, profiles=project.profiles, state="completed")
        reports = db.execute(
            "SELECT revision, body FROM reports WHERE release_id=? ORDER BY revision",
            (row["id"],),
        )
        latest = None
        for revision, (number, raw) in enumerate(reports, 1):
            if type(number) is not int or number != revision or not isinstance(raw, str):
                raise ValueError("Missing or invalid report revision")
            latest = unique_json(raw)
            if not isinstance(latest, dict) or any(
                type(latest.get(k)) is not type(v) or latest[k] != v
                for k, v in (identity | {"revision": revision}).items()
            ):
                raise ValueError("Report does not belong to this release")
        if latest is None:
            raise ValueError("Missing release report")
        # A late observation may have completed a formerly incomplete report. Only the
        # last revision is expected to describe the entire retained event set.
        batch = stored_batch(db, scope, row["id"], release, policy)
        checks = batch.checks(policy)
        totals = summarize(policy, release, checks, None)
        if latest.get("checks") != checks or any(
            type(latest.get(k)) is not type(v) or latest[k] != v
            for k, v in totals.items()
            if k not in ("previous_build", "changes")
        ):
            raise ValueError("Stored observations disagree with their report")


def _verify(path: Path):
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        check_schema(db)
        required = ("scopes", "releases", "events", "junit", "reports", "episodes")
        if (
            db.execute("PRAGMA integrity_check(1)").fetchall() != [("ok",)]
            or db.execute("PRAGMA foreign_key_check").fetchone()
            or any(not has_table(db, name) for name in required)
        ):
            raise ValueError("Invalid database")
        _verify_reports(db)


def _forget_destinations(copy: Path):
    """Remove retired recipient aliases only from a new, private copy."""
    with closing(sqlite3.connect(copy)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        if has_table(db, "channels"):
            db.execute("PRAGMA secure_delete = ON")
            db.execute("DROP TABLE channels")
            db.execute("VACUUM")
            return True
    return False


def _copy_db(src: Path, dst: Path):
    if src.is_symlink() or not src.is_file():
        raise ValueError("Invalid database file")
    with (
        closing(sqlite3.connect(src.absolute().as_uri() + "?mode=ro", uri=True)) as reader,
        closing(sqlite3.connect(dst)) as writer,
    ):
        reader.backup(writer)
        writer.execute("PRAGMA journal_mode = DELETE")
    dst.chmod(0o600)
    _forget_destinations(dst)
    _verify(dst)


def _profile(src: Path, dst: Path, scope: str):
    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = read_input(src, LIMIT)
    if src.name == "profile.json":
        decode(raw, scope)
    else:
        latest = unique_json(raw)
        if (
            not isinstance(latest, dict)
            or set(latest) != {"running", "snapshot"}
            or latest["running"] is not False
            or Snapshot.model_validate(latest["snapshot"]).state.scope != scope
        ):
            raise ValueError("Invalid or running profile")
    dst.write_bytes(raw)
    dst.chmod(0o600)


def backup(state: Path, destination: Path) -> int:
    _target(state, destination)
    with TemporaryDirectory(dir=destination.parent) as tmp, ExitStack() as stack:
        stage = Path(tmp, "backup")
        stage.mkdir(mode=0o700)
        # Keep writers out while SQLite copies a consistent snapshot from a second connection.
        stack.enter_context(database(state, write=True))
        _copy_db(filename(state), stage / "panicless.sqlite3")
        profiles = state / "traffic"
        if present(profiles):
            if profiles.is_symlink() or not profiles.is_dir():
                raise ValueError("Invalid traffic directory")
            for folder in profiles.iterdir():
                if not re.fullmatch(APP, folder.name) or folder.is_symlink() or not folder.is_dir():
                    raise ValueError("Unexpected profile")
                stack.enter_context(owner(folder))
                for name in ("profile.json", "latest.json"):
                    src = folder / name
                    if present(src):
                        _profile(src, stage / "traffic" / folder.name / name, folder.name)
        files = {str(f.relative_to(stage)): _digest(f) for f in stage.rglob("*") if f.is_file()}
        manifest = Manifest(format="panicless.backup.v1", files=files)
        raw = manifest.model_dump_json(indent=2)
        (stage / "manifest.json").write_text(raw + "\n", encoding="utf-8")
        (stage / "manifest.json").chmod(0o600)
        if present(destination):
            raise FileExistsError("Backup destination changed")
        stage.rename(destination)
        return len(files)


def recover(source: Path, state: Path) -> int:
    _target(source, state)
    manifest = Manifest.model_validate(
        unique_json(read_input(source / "manifest.json", CONFIG_LIMIT))
    )
    if "panicless.sqlite3" not in manifest.files:
        raise ValueError("Missing release history")
    with TemporaryDirectory(dir=state.parent) as tmp:
        stage = Path(tmp, "restored")
        stage.mkdir(mode=0o700)
        for relative, expected in manifest.files.items():
            src, dst = source / relative, stage / relative
            match = TRAFFIC.fullmatch(relative)
            if relative not in DATABASES and not match:
                raise ValueError("Unsupported backup member")
            if src.resolve() != source.resolve() / relative or not src.is_file():
                raise ValueError("Unexpected backup member")
            if relative == LEGACY_RECEIPTS:
                if _digest(src) != expected:
                    raise ValueError("Corrupt backup")
                continue
            if match:
                _profile(src, dst, match[1])
            else:
                shutil.copyfile(src, dst)
                dst.chmod(0o600)
            if _digest(dst) != expected:
                raise ValueError("Corrupt backup")
            if relative == "panicless.sqlite3":
                _verify(dst)
                if _forget_destinations(dst):
                    _verify(dst)
        if present(state):
            raise FileExistsError("Restore destination changed")
        stage.rename(state)
        return len(manifest.files.keys() - {LEGACY_RECEIPTS})
