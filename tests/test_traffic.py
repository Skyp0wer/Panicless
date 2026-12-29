"""Public MyShop commands and the boundary between the two Docker environments."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from examples.myshop.live import __main__ as live
from examples.myshop.live.defense.lab import running_image
from examples.myshop.live.traffic import runner
from panicless.stream.checkpoint import restore, save
from panicless.stream.model import ONION_SCOPE, SCOPE, SIZE, State
from panicless.stream.monitor import Monitor, Snapshot
from panicless.stream.report import dashboard

GOOD = b"<190>Dec 26 13:02:09 myshop: v1|catalog|200|1|0.019"
PULSE = GOOD.replace(b"catalog", b"pulse")


def test_minute_activity_counts_app_and_edge_separately_and_expires():
    m = Monitor(State(scope=SCOPE), 100)
    for i, frame in enumerate(
        (
            GOOD,
            GOOD.replace(b"catalog|200", b"export|403"),
            GOOD.replace(b"200|1", b"403|0"),
            PULSE,
            GOOD.replace(b"200|1", b"503|0"),
        )
    ):
        m.receive(frame, 100 + i * 5)
    m.receive(PULSE, 142)
    s = m.snapshot(159)
    assert s.total == s.minute == s.partial == 4
    assert s.recent.buckets == [1, 1, 1, 0, 1] + [0] * 7
    assert s.recent.actions == {"catalog": 3, "export": 1}
    assert (s.recent.edge, s.recent.rejected, s.recent.failed) == (1, 1, 1)
    assert "Ошибки 5xx 1" in dashboard(s)
    assert Snapshot.model_validate_json(s.model_dump_json()) == s
    assert m.snapshot(160).minute == 3
    assert m.snapshot(180).minute == 0
    assert m.snapshot(180).total == 4


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE, "edge.web." + "a" * 64])
@pytest.mark.parametrize("count", [0, SIZE - 1, SIZE, SIZE + 1])
def test_socket_restart_marks_one_boundary_without_inventing_requests(scope, count, tmp_path):
    path = tmp_path / "profile.json"
    first = Monitor.for_datagrams(State(scope=scope), 10)
    first.receive(PULSE, 10)
    for i in range(count):
        first.receive(GOOD, 11 + i)
    first.close()
    previous = first.state.model_copy(deep=True)
    save(path, previous.model_dump_json().encode())
    assert previous.gaps == 0
    assert restore(path, scope) == previous
    second = Monitor.for_datagrams(restore(path, scope), 40)
    expected = int(count > 0)
    assert second.dirty == bool(expected)
    assert second.state == previous.model_copy(update={"gaps": expected})
    for _ in range(2):
        s = second.snapshot(40)
        assert s.state.gaps == expected and s.interrupted and not s.minute
        assert s.total == count and not s.partial
    second.receive(GOOD, 41)
    assert second.snapshot(41).partial == 1
    assert second.state.groups == count // SIZE
    second.close()
    save(path, second.state.model_dump_json().encode())
    third = Monitor.for_datagrams(restore(path, scope), 42)
    assert third.state.gaps == expected + 1 and third.snapshot(42).total == count + 1
    assert "перерывов наблюдения" in dashboard(third.snapshot(42))


def test_socket_restart_is_separate_from_later_sequence_jump():
    m = Monitor.for_datagrams(State(scope=SCOPE, discarded=3, gaps=4), 10)
    for index in (55, 56, 59):
        m.receive(GOOD.replace(b"v1|", b"v2|") + f"|{index}".encode(), 11)
    row = m.snapshot(11)
    assert row.state.gaps == 6 and row.total == 6 and row.partial == 1 and row.state.discarded == 5
    assert not row.state.invalid and not row.state.groups
    assert "sequence" not in row.state.model_dump_json()


def test_socket_restart_at_maximum_gap_count_keeps_checkpoint_readable():
    state = State(scope=SCOPE, gaps=2**63 - 1, discarded=1)
    m = Monitor.for_datagrams(state, 20)
    m.receive(b"invalid", 21)
    assert State.model_validate_json(m.state.model_dump_json()).gaps == 2**63 - 1


def test_bad_recent_sums_are_rejected():
    m = Monitor(State(scope=SCOPE), 10)
    m.receive(GOOD, 11)
    doc = m.snapshot(12).model_dump()
    for name, value in (("actions", {"home": 0}), ("buckets", [0] * 12), ("edge", 2)):
        record = doc | {"recent": doc["recent"] | {name: value}}
        with pytest.raises(ValueError):
            Snapshot.model_validate(record)


@pytest.mark.parametrize("condition", ["live", "waiting", "stale", "storage", "degraded"])
def test_snapshot_exit_distinguishes_incomplete_data_from_an_alert(
    tmp_path, monkeypatch, condition
):
    m = Monitor(State(scope=SCOPE), 0)
    if condition != "waiting":
        for i in range(140):
            m.receive(GOOD if i < 100 else GOOD.replace(b"catalog", b"home"), i)
        assert m.state.open_alert
    if condition == "storage":
        m.storage_ok = False
    if condition == "degraded":
        m.receive(PULSE.replace(b"200", b"502"), 140)
    s = m.snapshot(190 if condition == "stale" else 140)
    monkeypatch.setattr(runner, "read_local", lambda: s)
    path = tmp_path / "test"
    assert live.run("traffic", path) == (0 if condition == "live" else 2)
    assert Snapshot.model_validate_json((path / "traffic.json").read_bytes()) == s
    html = (path / "traffic.html").read_text()
    assert "Приостановить" not in html and "href=" not in html
    assert not list(path.rglob("*.sqlite3"))


@pytest.mark.parametrize("addr", ["0.0.0.0:18766", "127.0.0.1:8080", "[::1]:18766", ""])
def test_export_never_contacts_an_unknown_binding(monkeypatch, addr):
    monkeypatch.setattr(runner, "compose", lambda *a: SimpleNamespace(returncode=0, stdout=addr))
    monkeypatch.setattr(
        runner, "HTTPConnection", lambda *a, **kw: pytest.fail("Unexpected connection")
    )
    with pytest.raises(ValueError):
        runner.read_local()


def test_stale_data_no_target_or_tracing_text_in_errors(tmp_path, monkeypatch, capsys):
    def bad(*args):
        raise ValueError("private-cookie-example")

    monkeypatch.setattr(runner, "exercise", bad)
    assert live.run("traffic-test", tmp_path / "test") == 2
    raw = (tmp_path / "test" / "traffic-test.json").read_text()
    out, err = capsys.readouterr()
    assert "private-cookie-example" not in raw + out + err and json.loads(raw)["exit"] == 2
    monkeypatch.setattr("sys.argv", ["myshop", "traffic-test", "--target", "other"])
    with pytest.raises(SystemExit) as exc:
        live.main()
    assert exc.value.code == 2


def step_sample(*, slow=False, partial=False, mode=b"pall", checkout=True):
    m = Monitor(State(scope=SCOPE), 100)
    for i in range(10 * SIZE + int(partial)):
        action = (b"checkout", b"export")[i % SIZE] if i % SIZE < 2 else b"catalog"
        if not checkout and action == b"checkout":
            action = b"catalog"
        data = GOOD.replace(b"catalog", action).replace(b"v1|", b"v2|")
        if slow and i // SIZE == 8:
            data = data.replace(b"0.019", b"0.140")
        m.receive(data + f"|{i + 1}".encode(), 100 + i / 100)
    pulse = PULSE.replace(b"pulse", mode).replace(b"v1|", b"v2|")
    m.receive(pulse + f"|{201 + int(partial)}".encode(), 103)
    return m.snapshot(103)


@pytest.mark.parametrize("kind", ["slow", "partial", "controls", "gap", "count", "phase", "ok"])
def test_failed_learning_step_keeps_bounded_indicators(tmp_path, monkeypatch, capsys, kind):
    snapshot = step_sample(
        slow=kind == "slow",
        partial=kind == "partial",
        mode=b"pcsv" if kind == "controls" else b"pall",
    )
    expected = dict(
        groups=11 if kind == "count" else 10,
        learned=10,
        phase="watch" if kind == "phase" else "normal",
        gaps=int(kind == "gap"),
    )

    def command(*args):
        return SimpleNamespace(
            returncode=0, stdout=snapshot.model_dump_json(), stderr="private-cookie-example"
        )

    def exercise(base, info):
        info["stage"] = "проверка потока"
        assert (
            runner.step(
                command, "stable", expected["groups"], expected["phase"], 10, gaps=expected["gaps"]
            )
            == snapshot
        )
        info.update(requests=200, alerts=[0], paused={"export": 0}, stage="готово")

    monkeypatch.setattr(runner, "exercise", exercise)
    dest = tmp_path / "test"
    assert live.run("traffic-test", dest) == (0 if kind == "ok" else 2)
    raw = (dest / "traffic-test.json").read_text()
    out, err = capsys.readouterr()
    assert not any(
        key in raw + out + err
        for key in (
            "private-cookie-example",
            "/api/",
            SCOPE,
            "panicless:",
            '"values"',
            '"reviews"',
            '"survey"',
        )
    )
    info = json.loads(raw)
    if kind == "ok":
        assert "mismatch" not in info and info["exit"] == 0 and not err
        return
    assert info["exit"] == 2 and "проверка потока" in err
    detail = info["mismatch"]
    assert detail["expected"] == expected
    actual = detail["observed"]
    assert actual["groups"] == 10 and actual["gaps"] == 0 and actual["phase"] == "normal"
    assert actual["partial"] == int(kind == "partial")
    assert actual["orders_guard"] == (kind != "controls")
    assert actual["learned"] == 10 - int(kind == "slow")
    assert actual["excluded"] == int(kind == "slow")
    assert detail["recent"] == (
        [dict(group=9, phase="watch", metrics=["latency"])] if kind == "slow" else []
    )


@pytest.mark.parametrize("broken", ["foreign", "malformed"])
def test_untrusted_or_foreign_sample_never_becomes_a_diagnosis(tmp_path, monkeypatch, broken):
    data = step_sample().model_dump()
    if broken == "foreign":
        data["state"]["scope"] = ONION_SCOPE
    else:
        data["state"]["history"][-1]["phase"] = "private-cookie-example"

    def exercise(base, info):
        runner.step(
            lambda *args: SimpleNamespace(returncode=0, stdout=json.dumps(data)),
            "stable",
            10,
            "normal",
            10,
        )

    monkeypatch.setattr(runner, "exercise", exercise)
    dest = tmp_path / "test"
    assert live.run("traffic-test", dest) == 2
    raw = (dest / "traffic-test.json").read_text()
    assert "private-cookie-example" not in raw and "mismatch" not in json.loads(raw)


def test_mismatched_sale_step_is_visible_even_without_a_learning_alert(tmp_path, monkeypatch):
    s = step_sample(checkout=False)

    def exercise(base, info):
        runner.step(
            lambda *args: SimpleNamespace(returncode=0, stdout=s.model_dump_json()),
            "stable",
            10,
            "normal",
            10,
        )

    monkeypatch.setattr(runner, "exercise", exercise)
    dest = tmp_path / "test"
    assert live.run("traffic-test", dest) == 2
    info = json.loads((dest / "traffic-test.json").read_text())
    assert info["mismatch"]["observed"]["unexpected_visits"] == list(range(1, 11))
    assert not info["mismatch"]["recent"]


def test_long_series_retains_only_the_validated_delivery_indicators(monkeypatch, tmp_path):
    from bench import weak_shop

    source = step_sample(partial=True)

    def run(base, info):
        info["stage"] = "groups-16"
        runner.sample(
            lambda *args: SimpleNamespace(returncode=0, stdout=source.model_dump_json()), "variable"
        )

    monkeypatch.setattr(weak_shop, "ROOT", tmp_path)
    monkeypatch.setattr(weak_shop, "run", run)
    assert weak_shop.main() == 2
    (result,) = tmp_path.glob("reports/measurements/*/weak-shop.json")
    data = json.loads(result.read_text())
    assert data["stage"] == "groups-16" and not data["complete"]
    assert data["mismatch"]["expected"] == {"gaps": 0}
    assert data["mismatch"]["observed"]["partial"] == 1
    assert "unexpected_visits" not in data["mismatch"]["observed"]


def test_isolated_runner_never_stops_permanent_shop_on_failure(monkeypatch):
    commands = []

    def invoke(args, **kwargs):
        commands.append(args)
        assert kwargs["timeout"] <= 60
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(runner.subprocess, "run", invoke)
    with pytest.raises(ValueError), runner.isolated():
        raise ValueError
    start, stop = commands
    assert start[:6] == stop[:6] and start[:3] == ["docker", "compose", "-p"]
    assert start[3].startswith("panicless-stream-")
    assert Path(start[5]) == runner.HERE / "compose.yaml"
    assert start[6:] == ["up", "-d", "--no-build"]
    assert stop[6:] == ["down", "--timeout", "3", "--volumes"]


@pytest.mark.parametrize("ids", ["", "x" * 64, ("a" * 64 + "\n") * 2])
def test_comparison_requires_exactly_one_running_container(ids, monkeypatch):
    monkeypatch.setattr(
        runner.subprocess, "run", lambda *a, **kw: pytest.fail("Unexpected inspect")
    )
    with pytest.raises(ValueError):
        running_image(lambda *a: SimpleNamespace(returncode=0, stdout=ids), "shop")


def test_log_format_is_an_allow_list_and_rules_are_not_changed():
    folder = runner.HERE
    conf = (folder / "traffic.conf.template").read_text()
    fmt = next(line for line in conf.splitlines() if line.startswith("log_format"))
    assert fmt.endswith("'v2|$shop_action|$status|$shop_response|$request_time|$myshop_serial';")
    assert "syslog:server=unix:/run/panicless/events.sock" in conf
    assert "modsecurity" not in conf.lower() and "proxy_pass" not in conf
    for name in ("$remote_addr", "$request_uri", "$http_", "$arg_", "$request_body", "$cookie_"):
        assert name not in conf
    lab = (folder / "compose.yaml").read_text()
    assert "network_mode: none" in lab and "ports:" not in lab
    real = (folder.parent / "compose.yaml").read_text()
    assert '["127.0.0.1:18766:8090"]' in real and "docker.sock" not in real + lab
    onion = (folder.parent / "onion/traffic.yaml").read_text()
    for compose in (lab, real, onion):
        assert "net.unix.max_dgram_qlen: 512" in compose and "network_mode: host" not in compose


def benchmark_samples(observations, mode, *, slow_group=False):
    m = Monitor(State(scope=SCOPE), 100)
    samples = [m.snapshot(100)]
    for index in range(observations):
        frame = GOOD
        if slow_group and 8 * SIZE <= index < 9 * SIZE:
            # One anomalous group, long before the final history window.
            frame = GOOD.replace(b"0.019", b"0.120")
        m.receive(frame.replace(b"v1|", b"v2|") + f"|{index + 1}".encode(), 100 + index / 100)
    pulse = PULSE.replace(b"pulse", mode).replace(b"v1|", b"v2|")
    m.receive(pulse + f"|{observations + 1}".encode(), 202)
    samples.append(m.snapshot(202))

    return samples


@pytest.mark.parametrize(
    ("observations", "mode", "scenario", "reason"),
    [
        (10200, b"pall", "normal", ""),
        (10199, b"pall", "normal", "ответы и наблюдения не совпали"),
        (10200, b"guardon", "normal", "защита"),
        (10200, b"pcsv", "normal", "защита заказов"),
        (10200, b"porders", "normal", "защита выгрузки"),
        (10200, b"pall", "slow", "групп вне обучения 1"),
        (10200, b"pall", "budget", "превышен бюджет задержки"),
        (10200, b"pall", "incomplete", "не все серии завершены"),
        (10200, b"pall", "failed", "измеритель вернул ошибку"),
    ],
    ids=[
        "complete",
        "short",
        "legacy",
        "csv-only",
        "orders-only",
        "excluded",
        "budget",
        "unfinished",
        "failed",
    ],
)
def test_benchmark_preserves_partial_totals_and_reports_incomplete(
    observations, mode, scenario, reason, tmp_path, monkeypatch, capsys
):
    from contextlib import nullcontext

    from bench import traffic

    samples = benchmark_samples(observations, mode, slow_group=scenario == "slow")
    if scenario == "slow":
        state = samples[-1].state
        assert state.excluded == 1 and state.alerts == 0 and state.learned == 509
        assert all(w.learned for w in state.history)

    def command(*args, timeout):
        assert args == ("run", "--rm", "--no-deps", "-T", "measure") and timeout == 300
        data = {
            "complete": scenario != "incomplete",
            "within_budget": scenario != "budget",
            "median_p95_ms": {"B": 4.1, "C": 10.1 if scenario == "budget" else 4.2},
            "warmup": [{"success": 100}] * 2,
            "runs": [{"success": 1000}] * 10,
        }
        failed = scenario in ("budget", "incomplete", "failed")
        return SimpleNamespace(returncode=int(failed), stdout=json.dumps(data))

    assert samples[0].total == 0
    monkeypatch.setattr(traffic, "ROOT", tmp_path)
    monkeypatch.setattr(traffic, "reference", lambda: {})
    monkeypatch.setattr(traffic, "running_image", lambda *_: "image")
    monkeypatch.setattr(traffic, "isolated", lambda: nullcontext(command))
    monkeypatch.setattr(traffic, "observed", lambda _: samples.pop(0))
    monkeypatch.setattr(traffic, "same_installation", lambda *_: None)
    assert traffic.main() == int(bool(reason))
    output = capsys.readouterr()
    assert "тревог 0" in output.out
    if reason:
        assert reason in output.err and "Проверка каталога не пройдена" in output.err
    else:
        assert not output.err
    (path,) = tmp_path.glob("reports/measurements/*/traffic.json")
    data = json.loads(path.read_text())
    assert data["responses"] == 10200 and data["received"] == observations
    assert data["partial"] == observations % 20
    # Completeness of measurements and a latency budget failure are separate.
    assert data["complete"] is (not reason or scenario in ("budget", "failed"))
    assert data["excluded"] == int(scenario == "slow")
    saved = Snapshot.model_validate_json((path.parent / "snapshot.json").read_bytes())
    assert saved.total == observations


def catalog_trace(*, slow=0, cold=False):
    from bench.groups import Trace

    m = Monitor(State(scope=SCOPE), 100)
    trace = Trace()
    for i in range(10200):
        group = i // 20 + 1
        frame = GOOD.replace(b"0.019", b"0.120") if group == slow else GOOD
        m.receive(frame.replace(b"v1|", b"v2|") + f"|{i + 1}".encode(), 100 + i / 100)
        if (i + 1) % 100 == 0 or cold and i == 19:
            trace.observe(m.snapshot(100 + i / 100))
    m.receive(PULSE.replace(b"pulse", b"pall").replace(b"v1|", b"v2|") + b"|10201", 202)
    return trace.dump(), m.snapshot(202)


@pytest.mark.parametrize(
    "index,phase,metrics",
    [(1, "outlier", []), (9, "watch", ["latency"]), (510, "watch", ["latency"])],
)
def test_diagnostic_keeps_only_index_phase_and_metric_names(index, phase, metrics):
    from bench.groups import summarize

    rows, final = catalog_trace(slow=index, cold=True)
    assert len(rows) == 510 and final.state.excluded == 1
    assert all(set(r) == {"index", "phase", "metrics"} for r in rows)
    # A final snapshot may catch a group that was still in flight at the last poll.
    report = summarize(rows[:-1], final)
    assert report == dict(
        complete=True,
        seen=510,
        expected=510,
        excluded=[dict(index=index, phase=phase, metrics=metrics)],
    )
    assert not ({"at", "values", "session", "scope"} & set(json.dumps(report).split('"')))


@pytest.fixture(scope="module")
def clean_catalog():
    return catalog_trace()


def test_diagnostics_detect_holes_and_reject_wrong_snapshot(clean_catalog):
    from bench.groups import summarize

    rows, final = clean_catalog
    assert summarize(rows, final)["complete"]
    assert summarize(rows[1:], final) == dict(complete=False, seen=509, expected=510, excluded=[])
    bad = rows[:-1] + [dict(rows[-1], phase="watch", metrics=["pace"])]
    with pytest.raises(ValueError):
        summarize(bad, final)
    with pytest.raises(ValueError):
        summarize(rows, final.model_copy(update={"state": State(scope=ONION_SCOPE)}))


@pytest.mark.parametrize(
    "change",
    [
        dict(index=0),
        dict(index=True),
        dict(index=511),
        dict(phase="unknown"),
        dict(path="marker"),
        dict(metrics=["latency"]),
        dict(phase="watch", metrics=["other", "other"]),
        dict(phase="watch", metrics=["marker"]),
        dict(phase="watch", metrics=[]),
    ],
)
def test_diagnostics_refuse_extra_content(clean_catalog, change):
    from bench.groups import summarize

    rows, final = clean_catalog
    with pytest.raises(ValueError):
        summarize([rows[0] | change, *rows[1:]], final)
    with pytest.raises(ValueError):
        summarize([rows[0], *rows[:-1]], final)


@pytest.mark.parametrize("scenario", ["clean", "incomplete", "unexpected", "raw", "slow"])
def test_diagnostic_cannot_overwrite_a_normal_measurement(
    tmp_path, monkeypatch, scenario, clean_catalog, capsys
):
    from contextlib import nullcontext

    from bench import traffic

    trace, final = catalog_trace(slow=9) if scenario == "slow" else clean_catalog
    initial = Monitor(State(scope=SCOPE), 100).snapshot(100)
    events = iter([initial, final])

    def command(*args, timeout):
        assert args == ("run", "--rm", "--no-deps", "-T", "measure", "python", "-m", "bench.groups")
        assert timeout == 300
        payload = dict(
            complete=True,
            within_budget=True,
            median_p95_ms={"B": 4.1, "C": 4.2},
            warmup=[dict(success=100)] * 2,
            runs=[dict(success=1000)] * 10,
        )
        if scenario != "unexpected":
            payload["diagnostic"] = trace[1:] if scenario == "incomplete" else trace
        if scenario == "raw":
            payload["diagnostic"] = [{"private": "forbidden marker"}]
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload))

    monkeypatch.setattr(traffic, "reference", lambda: {})
    monkeypatch.setattr(traffic, "running_image", lambda *_: "image")
    monkeypatch.setattr(traffic, "isolated", lambda: nullcontext(command))
    monkeypatch.setattr(traffic, "observed", lambda cmd: next(events))
    monkeypatch.setattr(traffic, "same_installation", lambda *_: None)
    monkeypatch.setattr(traffic, "LIVE", SimpleNamespace(get=lambda: object()))
    root = tmp_path / "diagnostics"
    expected = 2 if scenario in ("unexpected", "raw") else int(scenario != "clean")
    assert traffic.main(directory=root, diagnose=True) == expected
    out = capsys.readouterr()
    assert "forbidden marker" not in out.err + out.out + "".join(
        p.read_text() for p in root.iterdir()
    )
    info = json.loads((root / "traffic.json").read_bytes())
    assert info["diagnostic"] and info["complete"] is (expected == 0)
    if expected != 2:
        assert json.loads((root / "bench-shop.json").read_bytes())["diagnostic"] is True
        stats = json.loads((root / "groups.json").read_bytes())
        assert stats["complete"] is (scenario != "incomplete")
        if scenario == "slow":
            assert "группа 9" in out.out and "latency" in out.out
            assert stats["excluded"][0]["index"] == 9 and "групп вне обучения 1" in out.err


def test_diagnostic_requires_disposable_lab(monkeypatch, tmp_path):
    from bench import traffic

    monkeypatch.setattr(traffic, "reference", lambda: pytest.fail("Unexpected Docker access"))
    assert traffic.main(directory=tmp_path / "refused", diagnose=True) == 2


@pytest.mark.parametrize("reason", ["ok", "large", "status", "cache", "json", "scope"])
def test_group_poll_is_private_bounded_and_validated(clean_catalog, monkeypatch, reason):
    from bench import groups

    final = clean_catalog[1]
    raw = final.model_dump()
    if reason == "scope":
        raw["state"]["scope"] = ONION_SCOPE
    body = json.dumps(raw).encode()
    calls = []

    class Response:
        status = 503 if reason == "status" else 200

        def read(self, limit):
            assert limit == groups.LIMIT + 1
            if reason == "large":
                return body.ljust(limit)
            if reason == "json":
                return b'{"missing":1,"missing":2}'
            return body

        def getheader(self, name):
            assert name == "Cache-Control"
            return "public" if reason == "cache" else "no-store"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            calls.append("closed")

    def connect(host, port, timeout):
        assert (host, port, timeout) == ("127.0.0.1", 8090, 2)
        return SimpleNamespace(
            request=lambda verb, url: calls.append((verb, url)),
            getresponse=Response,
            close=lambda: calls.append("done"),
        )

    monkeypatch.setattr(groups, "HTTPConnection", connect)
    trace = groups.Trace()
    if reason == "ok":
        trace.poll()
        assert [x["index"] for x in trace.dump()] == list(range(495, 511))
    else:
        with pytest.raises(ValueError):
            trace.poll()
        assert not trace.dump()
    assert calls == [("GET", "/snapshot.json"), "closed", "done"]


@pytest.mark.parametrize("diagnose", [False, True])
def test_main_measurement_avoids_diagnostic_requests(monkeypatch, diagnose):
    from bench import pairs

    class Connection:
        def close(self):
            pass

    client = Connection()
    clock = iter(i / 1000 for i in range(5000))
    log = []
    polls = []
    monkeypatch.setattr(pairs, "HTTPConnection", lambda *a, **kw: client)
    monkeypatch.setattr(pairs, "fetch", lambda c: log.append(c))
    monkeypatch.setattr(pairs, "perf_counter", lambda: next(clock))
    monkeypatch.setattr(pairs, "sleep", lambda delay: None)
    trace = SimpleNamespace(poll=lambda: polls.append(len(log))) if diagnose else None
    data = pairs.sample(None, "B", 1, count=1000, trace=trace)
    assert log == [client] * 1000 and data["success"] == 1000
    assert polls == (list(range(100, 1001, 100)) if diagnose else [])
