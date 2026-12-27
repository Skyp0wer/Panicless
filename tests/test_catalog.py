import json
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from panicless import __main__ as command
from panicless import catalog

ROOT = Path(__file__).resolve().parents[1]


def cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["panicless", *map(str, args)])
    return command.main()


def test_builtin_manifests_are_unmodified_and_validated(monkeypatch, capsysbinary, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert cli(monkeypatch, "catalog") == 0
    data = json.loads(capsysbinary.readouterr().out)
    assert set(data) == {"export-access", "shop-safety"}
    for name, facts in data.items():
        assert cli(monkeypatch, "catalog", "--show", name) == 0
        raw = capsysbinary.readouterr().out
        assert raw == (ROOT / f"packages/{name}/package.json").read_bytes()
        assert sha256(raw).hexdigest() == facts["sha256"]
        assert facts["mode"] == "observe" and not facts["signature_verified"]
        assert facts["checks"] and facts["profiles"] == ["web", "onion"]
        local = tmp_path / "copy.json"
        local.write_bytes(raw)
        assert cli(monkeypatch, "catalog", "--validate", local) == 0
        assert json.loads(capsysbinary.readouterr().out) == facts
    with pytest.raises(ValueError):
        catalog.bundled("../package")


@pytest.mark.parametrize("kind", list(catalog.SCHEMAS))
def test_published_schema_uses_actual_input_models(kind, monkeypatch, capsys):
    assert cli(monkeypatch, "schema", kind) == 0
    schema = json.loads(capsys.readouterr().out)
    assert "2020-12" in schema.pop("$schema")
    assert schema == catalog.SCHEMAS[kind].model_json_schema()
    assert schema["additionalProperties"] is False


@pytest.mark.parametrize("change", ["unknown", "duplicate", "missing", "unknown-capability"])
def test_validate_rejects_bad_packages_without_creating_state(
    tmp_path, change, monkeypatch, capsys
):
    path = tmp_path / "manifest.json"
    manifest = json.loads(catalog.bundled("export-access").read_bytes())
    if change == "unknown":
        manifest["command"] = "private-example"
    if change == "duplicate":
        cases = manifest["requirements"][0]["cases"]
        cases.append(cases[0])
    if change == "missing":
        manifest["required_fields"].pop()
    if change == "unknown-capability":
        manifest["requires"].append("private-example")
    path.write_text(json.dumps(manifest))
    monkeypatch.chdir(tmp_path)
    assert cli(monkeypatch, "catalog", "--validate", path) == 2
    output = capsys.readouterr()
    assert not output.out and "private-example" not in output.err
    assert list(tmp_path.iterdir()) == [path]
