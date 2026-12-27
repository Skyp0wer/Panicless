"""Versioned, offline release statements for the universal Python wheel.

The signing identity is selected separately by the operator. Signatures for
declarative policy packages live in a different OpenSSH namespace.
"""

import csv
import re
import stat
import zlib
from base64 import urlsafe_b64encode
from email.parser import BytesParser
from hashlib import file_digest, sha256
from io import BytesIO, StringIO
from pathlib import Path
from typing import Annotated, Literal
from zipfile import BadZipFile, ZipFile

from pydantic import Field

from . import updates
from .inputs import read_input, unique_json
from .models import Record
from .stack.settings import SetupError, encode, save_file

PROJECT = "panicless-release-core"
NAMESPACE = "panicless-release-v1"
PART = r"(0|[1-9][0-9]{0,5})"
VERSION = rf"^{PART}\.{PART}\.{PART}(?:(\.dev|rc){PART})?$"
type Version = Annotated[str, Field(pattern=VERSION)]
type Hash = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
MAX_WHEEL = 16 * 1024 * 1024


def order(version):
    parsed = re.fullmatch(VERSION, version)
    if not parsed:
        raise ValueError("Unsupported version")
    x, y, z, stage, n = parsed.groups()
    return int(x), int(y), int(z), {".dev": 0, "rc": 1, None: 2}[stage], int(n or 0)


class Release(Record):
    format: Literal["panicless.release.v1"]
    project: Literal["panicless-release-core"]
    version: Version
    state: Literal[1]
    bytes: int = Field(gt=0, le=MAX_WHEEL)
    sha256: Hash

    @property
    def filename(self):
        return f"panicless_release_core-{self.version}-py3-none-any.whl"


def _record(z: ZipFile, path: str):
    """Check the closed SHA-256 RECORD format emitted by the Panicless build."""
    if z.getinfo(path).file_size > 1024 * 1024:
        raise ValueError("Excessive wheel index")
    pending = set(z.namelist())
    rows = StringIO(z.read(path).decode("utf-8"), newline="")
    for name, digest, size in csv.reader(rows, strict=True):
        if name not in pending:
            raise ValueError("Unknown or duplicate wheel entry")
        pending.remove(name)
        if name == path:
            if digest or size:
                raise ValueError("Unexpected RECORD self-reference")
            continue
        if size != str(z.getinfo(name).file_size):
            raise ValueError("Incorrect file size")
        with z.open(name) as stream:
            actual = file_digest(stream, "sha256").digest()
        if digest != "sha256=" + urlsafe_b64encode(actual).rstrip(b"=").decode("ascii"):
            raise ValueError("Incorrect wheel member hash")
    if pending:
        raise ValueError("Incomplete wheel index")


def inspect_wheel(release, raw):
    if len(raw) != release.bytes or sha256(raw).hexdigest() != release.sha256:
        raise SetupError("Не совпали размер или SHA-256 дистрибутива.")
    dist = f"panicless_release_core-{release.version}.dist-info/"
    try:
        with ZipFile(BytesIO(raw)) as z:
            seen = set()
            size = 0
            if not 4 <= len(z.infolist()) <= 2048:
                raise ValueError("Unexpected wheel size")
            for entry in z.infolist():
                name = entry.filename
                path = Path(name)
                size += entry.file_size
                if (
                    not name.startswith(("panicless/", dist))
                    or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]{0,240}", name)
                    or name != entry.orig_filename
                    or path.as_posix() != name
                    or ".." in path.parts
                    or name.casefold() in seen
                    or name.endswith((".pth", ".pyc", ".pyd", ".so"))
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1
                    or entry.compress_type not in (0, 8)
                    or size > 48 * 1024 * 1024
                ):
                    raise ValueError("Unexpected wheel member")
                seen.add(name.casefold())
            _record(z, dist + "RECORD")
            fields = BytesParser().parsebytes(z.read(dist + "METADATA"), headersonly=True)
            commands = z.read(dist + "entry_points.txt").strip()
            if (
                fields.get_all("Name") != [PROJECT]
                or fields.get_all("Version") != [release.version]
                or fields.get_all("Requires-Python") != [">=3.12"]
                or sorted(fields.get_all("Requires-Dist", []))
                != ["defusedxml<1,>=0.7.1", "pydantic<3,>=2.12"]
                or commands != b"[console_scripts]\npanicless = panicless.__main__:main"
                or b"Tag: py3-none-any" not in z.read(dist + "WHEEL").splitlines()
                or not z.read("panicless/__main__.py")
            ):
                raise ValueError("Incompatible wheel metadata")
    except (
        BadZipFile,
        KeyError,
        EOFError,
        OSError,
        RuntimeError,
        ValueError,
        zlib.error,
        csv.Error,
    ) as exc:
        raise SetupError("Некорректный или несовместимый wheel Panicless.") from exc


def statement(path: Path):
    match = re.fullmatch(r"panicless_release_core-([0-9a-z.]+)-py3-none-any\.whl", path.name)
    if not match:
        raise ValueError("Expected Panicless wheel")
    raw = read_input(path, MAX_WHEEL)
    item = Release(
        format="panicless.release.v1",
        project=PROJECT,
        version=match[1],
        state=1,
        bytes=len(raw),
        sha256=sha256(raw).hexdigest(),
    )
    inspect_wheel(item, raw)
    return item


def write_statement(wheel: Path):
    data = statement(wheel)
    save_file(wheel.parent / "release.json", encode(data.model_dump()), create=True)
    return data


def verify(folder: Path, key: bytes):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Expected a release directory")
    raw = read_input(folder / "release.json", 8192)
    sig = read_input(folder / "release.json.sig", 8192)
    try:
        signer = updates.verify(raw, sig, key, namespace=NAMESPACE)
    except ValueError as exc:
        raise SetupError("Издатель или подпись сборки не подтверждены.") from exc
    release = Release.model_validate(unique_json(raw))
    wheel = read_input(folder / release.filename, MAX_WHEEL)
    inspect_wheel(release, wheel)
    return release, signer, {"release.json": raw, "release.json.sig": sig, release.filename: wheel}
