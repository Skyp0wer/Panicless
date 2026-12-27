"""Offline data packages and their adapters. Nothing in a manifest is executable."""

from hashlib import sha256
from pathlib import Path

from .activity import Activity
from .advisor import Provider
from .controls import Controls, Receipts
from .inputs import CONFIG_LIMIT, RECORD_LIMIT, read_input, unique_json
from .models import Event, Package, Project, Release
from .stream.signals import Event as TrafficEvent
from .waf import WafEvidence

ENTRIES = {
    "export-access": (Package, "example/export-access"),
    "shop-safety": (Controls, "shop-safety"),
}
SCHEMAS = {
    "package": Package,
    "controls": Controls,
    "project": Project,
    "release": Release,
    "event": Event,
    "traffic": TrafficEvent,
    "activity": Activity,
    "signals": Receipts,
    "waf": WafEvidence,
    "provider": Provider,
}


def bundled(name: str) -> Path:
    if name not in ENTRIES:
        raise ValueError("Unknown builtin")
    root = Path(__file__).resolve().parent
    data = root / "data"
    if not data.is_dir():
        data = root.parent / "packages"
    return data / name / "package.json"


def inspect(path: Path, *, name: str | None = None) -> tuple[dict, bytes]:
    raw = read_input(path, CONFIG_LIMIT)
    document = unique_json(raw)
    if not isinstance(document, dict):
        raise ValueError("Expected a manifest")
    if document.get("format") == "panicless.controls.v1":
        if len(raw) > RECORD_LIMIT:
            raise ValueError("Oversized controls")
        content = Controls.model_validate(document)
        checks = [r.id for r in content.rules]
    else:
        content = Package.model_validate(document)
        checks = [case.id for case in content.requirements[0].cases]
    if name is not None and ENTRIES.get(name) != (type(content), content.id):
        raise ValueError("Incorrect bundled manifest")
    return {
        "format": content.format,
        "id": content.id,
        "version": content.version,
        "sha256": sha256(raw).hexdigest(),
        "profiles": content.profiles,
        "mode": content.mode,
        "checks": checks,
        "signature_verified": False,
    }, raw


def listing():
    return {name: inspect(bundled(name), name=name)[0] for name in ENTRIES}


def schema(name):
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **SCHEMAS[name].model_json_schema(mode="validation"),
    }
