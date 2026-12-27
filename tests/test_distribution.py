"""Local release metadata, approvals, detached signatures and atomic selection."""

import os
import stat
from argparse import Namespace
from base64 import urlsafe_b64encode
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile, ZipInfo

import pytest
from test_updates import sign

from panicless import distribution, runtime, updates
from panicless.stack.settings import SetupError

VERSION = "0.1.0.dev9"
PUBLISHER = "b" * 64


def wheel(
    tmp,
    *,
    version=VERSION,
    extra=None,
    name="panicless-release-core",
    command="panicless.__main__:main",
    external=0,
    bad_record=None,
):
    prefix = f"panicless_release_core-{version}.dist-info/"
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr(
            prefix + "METADATA",
            f"Name: {name}\nVersion: {version}\nRequires-Python: >=3.12\n"
            "Requires-Dist: defusedxml<1,>=0.7.1\nRequires-Dist: pydantic<3,>=2.12\n\n",
        )
        archive.writestr(prefix + "entry_points.txt", f"[console_scripts]\npanicless = {command}\n")
        archive.writestr(prefix + "WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
        archive.writestr("panicless/__main__.py", "def main(): return 0\n")
        if extra:
            info = ZipInfo(extra)
            info.external_attr = external
            archive.writestr(info, "data")
        rows = []
        for path in archive.namelist():
            raw = archive.read(path)
            digest = urlsafe_b64encode(sha256(raw).digest()).rstrip(b"=").decode()
            rows.append(f"{path},sha256={digest},{len(raw)}")
        rows.append(prefix + "RECORD,,")
        if bad_record == "size":
            rows[0] = rows[0].rsplit(",", 1)[0] + ",0"
        elif bad_record == "digest":
            rows[0] = rows[0].replace("sha256=", "sha256=x")
        elif bad_record == "omitted":
            rows.pop(0)
        elif bad_record == "self":
            rows.pop()
        elif bad_record == "duplicate":
            rows.append(rows[1])
        elif bad_record == "extra":
            rows.append("other.py,,")
        elif bad_record == "fields":
            rows[0] += ",extra"
        elif bad_record == "empty":
            rows[0] = rows[0].split(",")[0] + ",,"
        elif bad_record == "invalid_csv":
            rows[0] = '"' + rows[0]
        archive.writestr(prefix + "RECORD", "\n".join(rows) + "\n")
    target = tmp / f"panicless_release_core-{version}-py3-none-any.whl"
    target.write_bytes(buf.getvalue())
    return target


@pytest.mark.parametrize(
    "extra",
    [
        {"extra": "panicless/../other.py"},
        {"extra": "panicless/a/./b.py"},
        {"extra": "panicless/a//b.py"},
        {"extra": "panicless/entry.pth"},
        {"extra": "panicless/__MAIN__.py"},
        {"extra": "other/plugin.py"},
        {"extra": "panicless/module.so"},
        {"extra": "panicless/target", "external": stat.S_IFLNK << 16},
        {"name": "unexpected-project"},
        {"command": "other.module:main"},
    ],
)
def test_unexpected_content_not_signed(tmp_path, extra):
    with pytest.raises(SetupError):
        distribution.write_statement(wheel(tmp_path, **extra))
    assert not (tmp_path / "release.json").exists()


@pytest.mark.parametrize(
    "bad",
    [
        "0.1",
        "0.1.0a1",
        "0.1.0+build",
        "0.01.0",
        "0.1.0.dev00",
        "0.1.0rc",
        "0.0.0.0",
        "1.1.1234567",
        "",
    ],
)
def test_clear_order(bad):
    with pytest.raises(ValueError):
        distribution.order(bad)


def test_manifest_is_create_only_and_rejects_bad_bytes(tmp_path):
    path = wheel(tmp_path)
    release = distribution.write_statement(path)
    assert release.filename == path.name and release.project == distribution.PROJECT
    with pytest.raises(FileExistsError):
        distribution.write_statement(path)
    with pytest.raises(SetupError):
        distribution.inspect_wheel(release, path.read_bytes() + b" ")
    path.write_bytes(b"not a wheel")
    with pytest.raises(SetupError):
        distribution.statement(path)
    link = tmp_path / "other"
    link.symlink_to(path)
    with pytest.raises(ValueError):
        distribution.statement(link)


def test_signature_separate_from_policy_domain(tmp_path, monkeypatch):
    item = distribution.write_statement(wheel(tmp_path))
    manifest = (tmp_path / "release.json").read_bytes()
    signature = tmp_path / "release.json.sig"
    wrong = sign(tmp_path, manifest)
    signature.write_bytes(wrong["signature"].read_bytes())
    with pytest.raises(SetupError):
        distribution.verify(tmp_path, wrong["public_key"].read_bytes())
    with monkeypatch.context() as m:
        m.setattr(updates, "NAMESPACE", distribution.NAMESPACE)
        signed = sign(tmp_path, manifest)
    signature.write_bytes(signed["signature"].read_bytes())
    public = signed["public_key"].read_bytes()
    verified, signer, files = distribution.verify(tmp_path, public)
    assert verified == item and files["release.json"] == manifest
    assert len(signer) == 64
    (tmp_path / item.filename).write_bytes(b"broken")
    with pytest.raises(SetupError):
        distribution.verify(tmp_path, public)


def test_approval_scope_and_monotonicity(tmp_path):
    versions = ["0.1.0.dev8", "0.1.0.dev9", "0.1.0rc1", "0.1.0", "0.1.1.dev0"]
    assert sorted(reversed(versions), key=distribution.order) == versions
    old, high, rc, stable, _ = [
        distribution.statement(wheel(tmp_path, version=v)) for v in versions
    ]
    rolled = runtime.Selection(current=old, highest=high, previous=None, signer=PUBLISHER)

    def accept(item, path=tmp_path, signer=PUBLISHER, slot="a" * 32):
        return runtime.candidate(path, rolled, slot, item, signer)

    assert (
        len(
            {
                accept(high),
                accept(rc),
                accept(stable),
                accept(high, tmp_path / "other"),
                accept(high, slot="c" * 32),
            }
        )
        == 5
    )
    with pytest.raises(SetupError):
        accept(old)
    with pytest.raises(SetupError):
        accept(high.model_copy(update={"sha256": "d" * 64}))
    with pytest.raises(SetupError):
        accept(high, signer="e" * 64)


def test_broken_key_not_silently_replaced(tmp_path):
    root = tmp_path / "local"
    key = sign(tmp_path, b"test")["public_key"]
    params = Namespace(step="trust", public_key=key)
    with runtime.lock(root):
        first = runtime.run_locked(params, root)
        assert runtime.run_locked(params, root) == first
        (root / "publisher.pub").write_bytes(b"broken")
        with pytest.raises(SetupError):
            runtime.run_locked(params, root)
        (root / "publisher.pub").unlink()
        (root / "slots").mkdir()
        with pytest.raises(ValueError):
            runtime.run_locked(params, root)
        with pytest.raises(SetupError), runtime.lock(root):
            pytest.fail("Nested update")
    (root / "current").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        runtime.selected(root)


@pytest.mark.parametrize("failure", ["prepare", "before", "after"])
def test_switch_interruption_old_or_complete_current(tmp_path, monkeypatch, failure):
    root = tmp_path / "root"
    item = distribution.statement(wheel(tmp_path))
    plan = runtime.Selection(current=item, highest=item, signer=PUBLISHER, previous=None)

    def prepare(target, *args):
        (target / "env/bin").mkdir(parents=True)
        return "a" * 64

    monkeypatch.setattr(runtime, "prepare", prepare)
    replace = os.replace

    with runtime.lock(root):
        runtime.switch(root, item, {}, plan, None)
        initial = runtime.selected(root)

        def fail(*args):
            raise KeyboardInterrupt

        def change(src, dst):
            if Path(dst) == root / "current":
                if failure == "after":
                    replace(src, dst)
                fail()
            else:
                replace(src, dst)

        if failure == "prepare":
            monkeypatch.setattr(runtime, "prepare", fail)
        else:
            monkeypatch.setattr(os, "replace", change)
        with pytest.raises(KeyboardInterrupt):
            runtime.switch(root, item, {}, plan, None)
        current = runtime.selected(root)
        assert (initial == current) == (failure != "after")
        assert current[1].current == item and (root / "current/bin").is_dir()
        assert len(list((root / "slots").iterdir())) == (2 if failure == "after" else 1)
        assert not list(root.glob("switch-*"))


def test_installed_dependencies_bound_to_receipt(tmp_path, monkeypatch):
    path = wheel(tmp_path)
    env = tmp_path / "env"
    site = env / "lib/python3.12/site-packages"
    (env / "bin").mkdir(parents=True)
    launcher = env / "bin/panicless"
    launcher.write_text("launcher")
    launcher.chmod(0o600)
    (env / "pyvenv.cfg").write_text("example")
    with ZipFile(path) as archive:
        for name in archive.namelist():
            file = site / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(archive.read(name))

    def inventory():
        return runtime.inventory(env, path.read_bytes())

    with pytest.raises(ValueError, match="Missing console launcher"):
        inventory()
    launcher.chmod(0o700)
    if not os.access(launcher, os.X_OK):
        # A noexec tmpfs correctly forbids this synthetic launcher. Exercise that
        # rejection, then model just its access bit for the file-inventory assertions.
        with pytest.raises(ValueError, match="Missing console launcher"):
            inventory()
        access = os.access

        def executable(file, mode, **kwargs):
            if file == launcher and mode == os.X_OK:
                return True
            return access(file, mode, **kwargs)

        monkeypatch.setattr(os, "access", executable)
    before = inventory()
    (site / "dependency.py").write_text("new")
    assert inventory() != before
    (site / "panicless/extra.py").write_text("extra")
    with pytest.raises(ValueError):
        inventory()
    (site / "panicless/extra.py").unlink()
    (site / "panicless/__main__.py").write_bytes(b"changed")
    with pytest.raises(ValueError):
        inventory()


@pytest.mark.parametrize(
    "change",
    ["size", "digest", "omitted", "self", "duplicate", "extra", "fields", "empty", "invalid_csv"],
)
def test_wheel_file_index_matches_every_member_before_use(tmp_path, change):
    path = wheel(tmp_path, bad_record=change)
    with pytest.raises(SetupError):
        distribution.write_statement(path)
    assert not (tmp_path / "release.json").exists()
