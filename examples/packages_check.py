"""Verify the relationship between the source tree, sdist and installed wheel.

Run from a trusted source tree. No installation, archive extraction, or network.
"""

import argparse
import sys
import tarfile
import tomllib
from email.parser import BytesParser
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

if __package__:
    from .source_identity import ROOT, manifest, relevant
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from source_identity import ROOT, manifest, relevant

from panicless.distribution import MAX_WHEEL, statement
from panicless.inputs import read_input
from panicless.runtime import inventory
from panicless.stack.settings import SetupError, encode, fingerprint, save_file

META = tomllib.loads((ROOT / "pyproject.toml").read_text())
VERSION = META["project"]["version"]
PREFIX = "panicless_release_core-" + VERSION
BASELINES = {"0.1.0.dev8", "0.1.1rc1", "0.1.1rc2", "0.1.1rc3"}


def check_metadata(raw: bytes):
    metadata = BytesParser().parsebytes(raw, headersonly=True)
    expected = {
        "Name": META["project"]["name"],
        "Version": VERSION,
        "License-Expression": "MIT",
        "License-File": "LICENSE",
    }
    if (
        metadata.defects
        or "License" in metadata
        or any(metadata.get_all(k) != [v] for k, v in expected.items())
    ):
        raise ValueError("Unexpected package identity or license")


def source(path: Path, tree):
    if path.name != PREFIX + ".tar.gz":
        raise ValueError("Unexpected source name")
    raw = read_input(path, 64 * 1024 * 1024)
    seen = set()
    files = {}
    has_metadata = False
    size = 0
    try:
        with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
            for entry in archive:
                name = Path(entry.name)
                if (
                    name.is_absolute()
                    or ".." in name.parts
                    or "\\" in entry.name
                    or not name.parts
                    or name.parts[0] != PREFIX
                    or name.as_posix() != entry.name.rstrip("/")
                    or (entry.isfile() and len(name.parts) < 2)
                    or not (entry.isfile() or entry.isdir())
                    or name.as_posix().casefold() in seen
                    or len(seen) >= 4096
                ):
                    raise ValueError("Unexpected archive member")
                seen.add(name.as_posix().casefold())
                if entry.isdir():
                    continue
                size += entry.size
                if size > 64 * 1024 * 1024 or entry.size > 8 * 1024 * 1024:
                    raise ValueError("Excessive source archive")
                relative = name.relative_to(PREFIX)
                with archive.extractfile(entry) as stream:
                    data = stream.read(entry.size + 1)
                if relative == Path("PKG-INFO"):
                    check_metadata(data)
                    has_metadata = True
                    continue
                if not relevant(relative):
                    raise ValueError("Unrecognised source file")
                path = ROOT / relative
                if path.resolve() != path:
                    raise ValueError("Unexpected source link")
                if data != read_input(path, 8 * 1024 * 1024):
                    raise ValueError("Source file changed")
                files[relative.as_posix()] = sha256(data).hexdigest()
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError("Invalid archive") from exc
    if tree != files or not has_metadata:
        raise ValueError("Incomplete source")
    return sha256(raw).hexdigest()


def wheel_bytes(path, tree):
    info = statement(path)
    if info.version != VERSION:
        raise ValueError("Wrong wheel version")
    raw = read_input(path, MAX_WHEEL)
    if sha256(raw).hexdigest() != info.sha256:
        raise ValueError("Changed wheel")
    included = META["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    expected = {f: f for f in tree if f.startswith("panicless/")}
    expected.update({v: k for k, v in included.items()})
    with ZipFile(BytesIO(raw)) as z:
        info = f"{PREFIX}.dist-info/"
        required = {info + "METADATA", info + "licenses/LICENSE"}
        if not required.issubset(z.namelist()):
            raise ValueError("Missing license or metadata")
        check_metadata(z.read(info + "METADATA"))
        if sha256(z.read(info + "licenses/LICENSE")).hexdigest() != tree["LICENSE"]:
            raise ValueError("Different license in wheel")
        if {n for n in z.namelist() if n.startswith("panicless/")} != set(expected):
            raise ValueError("Wheel file set changed")
        for name, src in expected.items():
            if sha256(z.read(name)).hexdigest() != tree[src]:
                raise ValueError("Wheel and source differ")
    return raw


def verify(archive, wheel, *, installed=False):
    tree = manifest()
    tar_digest = source(archive, tree)
    raw = wheel_bytes(wheel, tree)
    result = dict(
        version=VERSION,
        source_sha256=fingerprint(tree),
        archive_sha256=tar_digest,
        wheel_sha256=sha256(raw).hexdigest(),
        installed=installed,
    )
    if installed:
        prefix = Path(sys.prefix)
        if sys.prefix == sys.base_prefix or not Path(
            sys.modules["panicless"].__file__
        ).resolve().is_relative_to(prefix.resolve()):
            raise ValueError("Expected a separate environment")
        # A regular virtual environment can have any name, unlike managed upgrade slots.
        result["installation_sha256"] = inventory(prefix, raw)
    if manifest() != tree:
        raise ValueError("Source changed during validation")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--installed", action="store_true")
    args = parser.parse_args(argv)
    try:
        value = verify(args.archive, args.wheel, installed=args.installed)
        if args.out:
            save_file(args.out, encode(value), create=True)
        print(encode(value).decode().strip())
        return 0
    except (OSError, ValueError, KeyError, SetupError):
        print("Проверьте версию и состав архивов, окружение и путь к результату.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
