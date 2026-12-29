"""Portable stream ingestion and scope separation with the public wheel entrypoint."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from panicless import dashboard, observe, sdk
from panicless.history import check_release
from panicless.stream.checkpoint import owner
from panicless.workspace import Grant

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
ADMIN = Grant(role="owner", project="myshop", environment="staging")
LINE = b'{"action":"catalog","status":200,"upstream":true,"elapsed_ms":7}'
SHIFT = LINE.replace(b"catalog", b"session")


def install(tmp, build="A"):
    return check_release(
        project=SHOP / "project.json",
        package=ROOT / "packages/export-access/package.json",
        release=SHOP / build,
        state=tmp,
    )


def run(tmp, ingress, data, *options):
    return subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "panicless",
            "observe",
            "--state",
            str(tmp),
            "--project",
            "myshop",
            "--environment",
            "staging",
            "--deployment",
            "release-183",
            "--ingress",
            ingress,
            "--out",
            str(tmp / ingress),
            *options,
        ],
        input=data,
        capture_output=True,
        timeout=10,
    )


@pytest.mark.parametrize("ingress", ["web", "onion"])
def test_periodic_write_preserves_counts_but_never_inserts_an_incomplete_group(tmp_path, ingress):
    report = install(tmp_path)
    key = observe.identity(report, ingress)
    path = tmp_path / "traffic" / key / "profile.json"

    def data():
        yield LINE
        # Simulate reading the checkpoint while the importer is still active.
        saved = observe.restore(path, key)
        assert saved.discarded == 1 and not saved.groups
        assert observe.summary(tmp_path, report, ingress)["total"] == 1
        yield from [LINE] * 19

    assert not observe.consume(tmp_path, ADMIN, ingress, "release-183", tmp_path / "out", data())
    complete = observe.restore(path, key)
    assert complete.groups == 1 and not complete.discarded
    assert observe.summary(tmp_path, report, ingress)["total"] == 20


def test_two_streams_equality_restart_label_and_release_change(tmp_path):
    a = install(tmp_path)
    assert run(tmp_path, "web", (LINE + b"\n") * 100).returncode == 0
    assert run(tmp_path, "web", (SHIFT + b"\n") * 40).returncode == 0
    assert run(tmp_path, "onion", (SHIFT + b"\n") * 140).returncode == 0
    web = observe.summary(tmp_path, a, "web")
    onion = observe.summary(tmp_path, a, "onion")
    assert web["delivery"] == onion["delivery"] == "stopped"
    assert web["total"] == onion["total"] == 140
    assert web["open"] and web["alerts"] == 1 and not onion["open"]
    assert web["learned"] == 5 and onion["learned"] == 7
    assert run(tmp_path, "web", b"", "--review", "7", "--reason", "exercise").returncode == 0
    assert "Плановая проверка" in (tmp_path / "web/traffic.html").read_text()
    assert "Onion" in (tmp_path / "onion/traffic.html").read_text()
    panel = dashboard.render(dashboard.snapshot(tmp_path))
    assert "История обучения" in panel and "Устойчивое отклонение" in panel
    b = install(tmp_path, "B")
    assert observe.summary(tmp_path, b, "web") is None
    assert run(tmp_path, "web", LINE).returncode == 2
    assert "История обучения" not in dashboard.render(dashboard.snapshot(tmp_path))


@pytest.mark.parametrize(
    "bad",
    [
        b"private-example",
        b"x" * 28000,
        b'{"action":"catalog","raw":"private-example"}',
        LINE.replace(b"200", b'200,"status":200'),
        LINE.replace(b"7}", b'"7"}'),
    ],
)
def test_bad_stream_is_bounded_and_excluded_until_good_health_pulse(tmp_path, bad):
    a = install(tmp_path)
    data = b"\n".join([LINE, bad, LINE, LINE.replace(b"catalog", b"pulse"), *([LINE] * 100)])
    proc = run(tmp_path, "web", data)
    assert proc.returncode == 2 and b"private-example" not in proc.stdout + proc.stderr
    state = observe.summary(tmp_path, a, "web")
    assert state["gaps"] == 1 and state["learned"] == 5
    for p in tmp_path.rglob("*"):
        if p.is_file():
            assert b"private-example" not in p.read_bytes()


def test_single_writer_age_guard_and_forbidden_extra_fields(tmp_path):
    report = install(tmp_path)
    directory = tmp_path / "traffic" / observe.identity(report, "web")
    directory.mkdir(parents=True)
    with owner(directory), pytest.raises(BlockingIOError):
        observe.consume(tmp_path, ADMIN, "web", "release-183", tmp_path / "out", [LINE])
    assert observe.consume(tmp_path, ADMIN, "web", "release-183", tmp_path / "out", []) == 2
    assert not observe.summary(tmp_path, report, "web")["history"]
    path = directory / "latest.json"
    dirty = json.loads(path.read_bytes())
    dirty["snapshot"]["state"]["scope"] = observe.identity(report, "onion")
    path.write_text(json.dumps(dirty))
    assert observe.summary(tmp_path, report, "web") == {"delivery": "unavailable"}
    with pytest.raises(PermissionError):
        observe.consume(
            tmp_path,
            ADMIN.model_copy(update={"role": "developer"}),
            "web",
            "release-183",
            tmp_path / "out",
            [],
        )


def test_following_input_stops_at_cutover_without_learning_a_mixed_group(tmp_path):
    a = install(tmp_path)

    def changes():
        yield from [LINE] * 110
        install(tmp_path, "B")
        yield from [SHIFT] * 60

    assert (
        observe.consume(tmp_path, ADMIN, "web", a["deployment"], tmp_path / "out", changes()) == 2
    )
    web = observe.summary(tmp_path, a, "web")
    assert web["delivery"] == "stopped" and web["learned"] == 5
    assert len(web["history"]) == 5 and not web["alerts"]
    assert observe.summary(tmp_path, install(tmp_path, "B"), "web") is None


def tag(report, **overrides):
    labels = {k: report[k] for k in ("project", "environment", "deployment", "build")}
    return sdk.envelope(**({"ingress": "web", **labels} | overrides), event=LINE)


def test_follow_isolates_cutover_and_discards_delayed_rows(tmp_path):
    a = install(tmp_path)
    b = None

    def incoming():
        nonlocal b
        yield from [tag(a)] * 19
        b = install(tmp_path, "B")
        yield from [tag(b)] * 20
        yield tag(a)
        yield from [tag(b)] * 100

    assert observe.follow(tmp_path, ADMIN, "web", None, tmp_path / "out", incoming()) == 2
    before = observe.summary(tmp_path, a, "web")
    after = observe.summary(tmp_path, b, "web")
    assert before["total"] == 19 and before["learned"] == 0
    assert after["total"] == 120 and after["learned"] == 6 and after["gaps"] == 1


def test_follow_rolls_on_idle_without_drop(tmp_path):
    a = install(tmp_path)

    def incoming():
        yield from [tag(a)] * 20
        b = install(tmp_path, "B")
        yield None
        yield from [tag(b)] * 40

    assert observe.follow(tmp_path, ADMIN, "web", "release-183", tmp_path / "out", incoming()) == 0
    assert observe.summary(tmp_path, a, "web")["total"] == 20


@pytest.mark.parametrize(
    "override",
    [{"project": "other"}, {"ingress": "onion"}, {"environment": "prod"}, {"build": "wrong"}],
)
def test_follow_cli_requires_trusted_scope(tmp_path, override):
    a = install(tmp_path)
    assert run(tmp_path, "web", tag(a, **override) + tag(a) * 20, "--follow").returncode == 2
    assert observe.summary(tmp_path, a, "web")["total"] == 20
