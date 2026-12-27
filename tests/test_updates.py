"""Verify policies with real transient OpenSSH keys. Never open a user's keyring."""

import json
import subprocess
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

import pytest

from panicless import __main__ as command
from panicless import updates
from panicless.history import check_release
from panicless.workspace import Grant, database, lookup

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "examples/myshop"
PACKAGE = ROOT / "packages/export-access/package.json"
OWNER = Grant(project="myshop", environment="staging", role="owner")


def release(tmp, name):
    return check_release(
        project=tmp / "project.json", package=PACKAGE, release=tmp / name, state=tmp / "state"
    )


def sign(tmp, raw):
    policy = tmp / "update.json"
    policy.write_bytes(raw)
    public = tmp / "test.pub"
    with TemporaryDirectory() as folder:
        key = Path(folder) / "test_only"
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
            check=True,
            timeout=5,
        )
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "sign", "-n", updates.NAMESPACE, "-f", str(key)],
            input=raw,
            capture_output=True,
            check=True,
            timeout=5,
        )
        public.write_bytes(key.with_suffix(".pub").read_bytes())
    signature = tmp / "update.sig"
    signature.write_bytes(result.stdout)
    return dict(package=policy, signature=signature, public_key=public)


@pytest.fixture
def signed(tmp_path):
    project = json.loads((SOURCE / "project.json").read_bytes()) | {"policy_id": "shop-safety"}
    (tmp_path / "project.json").write_text(json.dumps(project))
    policy = json.loads((ROOT / "packages/shop-safety/package.json").read_bytes())
    policy["rules"] = policy["rules"][:1]
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    for release_id in ("A", "B", "C", "C-late"):
        copytree(SOURCE / release_id, tmp_path / release_id)
    release(tmp_path, "A")
    policy["rules"].append(dict(id="account", kind="nosniff", group="account"))
    policy["version"] = "1.1.0"
    return sign(tmp_path, json.dumps(policy).encode())


def test_signed_comparison_approval_late_data_and_rollback(tmp_path, signed, monkeypatch, capsys):
    def run(action, code=0, **extra):
        argv = [
            "panicless",
            "policy",
            action,
            "--project",
            "myshop",
            "--environment",
            "staging",
            "--state",
            str(tmp_path / "state"),
        ]
        for name, value in extra.items():
            argv += ["--" + name.replace("_", "-"), str(value)]
        monkeypatch.setattr("sys.argv", argv)
        assert command.main() == code
        out, err = capsys.readouterr()
        assert "test_only" not in err
        if not code:
            return json.loads(out)

    proposal = run("stage", **signed)
    assert (proposal["from"], proposal["to"]) == ("1.0.0", "1.1.0")
    assert proposal["before"] == {"passed": 2}
    assert proposal["after"] == {"passed": 2, "insufficient_data": 2}
    assert len(proposal["differences"]) == 2
    run("approve", code=2, approval="no")
    assert release(tmp_path, "B")["controls"]["version"] == "1.0.0"
    run("approve", code=2, approval=proposal["approval"])  # more evidence
    proposal = run("stage", **signed)
    run("approve", approval=proposal["approval"])
    run("approve", code=2, approval=proposal["approval"])
    c = release(tmp_path, "C")
    assert c["controls"]["version"] == "1.1.0"
    previous = run("rollback")
    assert previous["to"] == "1.0.0"
    run("approve", approval=previous["approval"])
    late = release(tmp_path, "C-late")
    assert late["revision"] == 2 and late["controls"]["version"] == "1.1.0"
    run("stage", code=2, **signed)  # cannot replay previously activated update
    with database(tmp_path / "state") as db:
        item = updates.installation(db, lookup(db, OWNER))
        assert updates.load(db, item["scope"], item["active"]).version == "1.0.0"


@pytest.mark.parametrize("fault", ["wrong-key", "modified", "unsigned", "bad-kind", "wrong-id"])
def test_failed_signature_or_compatibility_leaves_current_policy_untouched(tmp_path, signed, fault):
    if fault == "wrong-key":
        other = tmp_path / "other"
        other.mkdir()
        signed["public_key"] = sign(other, b"example")["public_key"]
    if fault == "modified":
        signed["package"].write_bytes(signed["package"].read_bytes() + b"\n")
    if fault == "unsigned":
        signed["signature"].write_bytes(b"")
    if fault in ("bad-kind", "wrong-id"):
        policy = json.loads(signed["package"].read_bytes())
        if fault == "bad-kind":
            policy["rules"][0]["kind"] = "external-code"
        else:
            policy["id"] = "unknown"
        signed = sign(tmp_path, json.dumps(policy).encode())
    with pytest.raises(ValueError), database(tmp_path / "state", write=True) as db:
        updates.propose(db, OWNER, **signed)
    assert release(tmp_path, "B")["controls"]["version"] == "1.0.0"


@pytest.mark.parametrize("role", ["developer", "viewer"])
def test_only_owner_can_accept_or_prepare(tmp_path, signed, role):
    with database(tmp_path / "state", write=True) as db:
        actor = OWNER.model_copy(update={"role": role})
        with pytest.raises(PermissionError):
            updates.propose(db, actor, **signed)
        proposal = updates.propose(db, OWNER, **signed)
        with pytest.raises(PermissionError):
            updates.decide(db, actor, proposal["approval"], accept=True)
        with pytest.raises(PermissionError):
            updates.revert(db, actor)
        assert (
            updates.decide(db, OWNER, proposal["approval"], accept=False)["decision"] == "rejected"
        )
