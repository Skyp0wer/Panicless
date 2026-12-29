"""One causal history per owner-assigned ingress. No cross-loading or raw evidence."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from examples.myshop.live import private_lab
from examples.myshop.live.traffic.onion import Incomplete, evidence
from panicless.stream.checkpoint import restore, save
from panicless.stream.model import ONION_SCOPE, SCOPE, State, measure, scope_for
from panicless.stream.monitor import Monitor
from panicless.stream.report import dashboard
from panicless.stream.signals import Event

GOOD = b"<190>Dec 26 13:02:09 myshop: v1|catalog|200|1|0.019"


@pytest.mark.parametrize("ingress", ["web", "onion"])
def test_scopes_are_bound_by_owner_and_checked_on_every_restore(tmp_path, ingress):
    scope = scope_for(ingress)
    assert scope == (ONION_SCOPE if ingress == "onion" else SCOPE)
    other = SCOPE if ingress == "onion" else ONION_SCOPE
    path = tmp_path / "profile.json"
    m = Monitor(restore(path, scope), 100)
    for i in range(100):
        m.receive(GOOD, 100 + i)
    save(path, m.state.model_dump_json().encode())
    with pytest.raises(ValueError):
        restore(path, other)
    view = dashboard(m.snapshot(201))
    assert ("Onion · сборка C" in view) == (ingress == "onion")
    assert ("Веб · сборка C" in view) == (ingress == "web")
    assert restore(path, scope) == m.state and m.state.learned == 5
    with pytest.raises(ValueError):
        scope_for("auto")


def valid():
    return dict(
        ingress="onion",
        groups=9,
        requests=180,
        learned=5,
        excluded=4,
        alerts=1,
        total_alerts=2,
        total_requests=220,
        order_cooldown=dict(
            reads=[401] * 3,
            writes=[422] * 3,
            retry_after=[15, 15],
            signed_in=200,
            corrected=201,
            independent=422,
            added=1,
            restored=[401, 422],
        ),
        cooldown=dict(
            denials=[403] * 3,
            retry_after=[15, 13],
            independent=403,
            guest=401,
            manager=[200, 200],
            checkout=201,
            restored=403,
        ),
        phases=["learning"] * 4 + ["ready", "watch", "alert", "recovering", "recovered"],
    )


@pytest.mark.parametrize(
    "change",
    [
        {"ingress": "web"},
        {"groups": 8},
        {"started": 100},
        {"alerts": False},
        {"phases": ["ready"] * 9},
        {"requests": 181},
        {"total_alerts": 1},
        {"total_requests": 219},
        {"order_cooldown": None},
        {"learned": 9},
        {"excluded": 0},
        {"address": "private-example"},
    ],
)
def test_incomplete_or_extra_tor_measurements_leave_no_report(tmp_path, change):
    with pytest.raises(ValueError):
        evidence(tmp_path, valid() | change)
    assert not list(tmp_path.iterdir())
    evidence(tmp_path, valid())
    assert "180" in (tmp_path / "onion-traffic.html").read_text()


@pytest.mark.parametrize(
    "change",
    [
        dict(reads=[401, 401]),
        dict(writes=[422, 422, 429]),
        dict(retry_after=[15, 0]),
        dict(added=True),
        dict(added=2),
        dict(added=0),
        dict(restored=[422, 401]),
        dict(confirmed=True),
        dict(independent=429),
        dict(corrected=429),
        dict(signed_in=401),
    ],
)
def test_require_complete_anonymous_order_evidence(tmp_path, change):
    data = valid()
    data["order_cooldown"].update(change)
    with pytest.raises(ValueError):
        evidence(tmp_path, data)
    assert not list(tmp_path.iterdir())


def test_disposable_compose_never_reuses_live_volumes(monkeypatch, tmp_path):
    commands = []

    def invoke(args, **kw):
        commands.append(args)
        return SimpleNamespace(returncode=2 if "up" in args else 0)

    monkeypatch.setattr(private_lab.subprocess, "run", invoke)
    with pytest.raises(ValueError):
        private_lab.run_private_lab(streaming=tmp_path)
    start, stop = commands
    assert start[:8] == stop[:8]
    assert start[3].startswith("panicless-onion-")
    assert Path(start[7]).name == "traffic.yaml"
    assert start[-1] == "observer"
    assert stop[-4:] == ["down", "--timeout", "5", "--volumes"]
    overlay = Path(start[7]).read_text()
    assert "ports:" not in overlay and "external:" not in overlay
    assert "network_mode: service:waf" in overlay and "MYSHOP_INGRESS: onion" in overlay


@pytest.fixture
def transport_module(monkeypatch):
    import runpy
    import sys

    from examples.myshop.live import check_shop

    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(sys.modules, "control", SimpleNamespace(measure_all=None))
    monkeypatch.setitem(sys.modules, "socks", SimpleNamespace())
    return runpy.run_path(str(private_lab.HERE / "onion/onion_client.py"))


@pytest.mark.parametrize(
    "case",
    [
        "late",
        "never",
        "exit",
        "stall",
        "status",
        "ingress",
        "wrong_build",
        "deadline",
        "paused",
        "cut",
    ],
)
def test_builtin_origin_waits_only_before_its_first_health_request(transport_module, case):
    ready = transport_module["_shop_ready"]
    attempts = []
    requests = []
    closed = []
    elapsed = 0.0

    def wait(n):
        nonlocal elapsed
        assert 0 < n <= 0.1
        elapsed += n if case != "paused" else 60
        assert elapsed < 70

    class Connection:
        def __init__(self, address, port, *, timeout):
            assert address == "127.0.0.1" and port == 18000 and 0 < timeout <= 1
            attempts.append(elapsed)
            self.connected = False

        def connect(self):
            if case in ("never", "paused") or (case == "late" and elapsed < 6):
                raise ConnectionRefusedError()
            self.connected = True

        def request(self, method, path):
            nonlocal elapsed
            assert (method, path) == ("GET", "/health")
            if not self.connected:
                self.connect()
            requests.append(1)
            if case == "stall":
                raise TimeoutError()
            if case == "cut":
                raise ConnectionRefusedError()
            if case == "deadline":
                elapsed += 16

        def getresponse(self):
            return SimpleNamespace(
                status=503 if case == "status" else 200,
                read=lambda: {
                    "ingress": b'{"build":"C","ingress":"web"}',
                    "wrong_build": b'{"build":"B","ingress":"onion"}',
                }.get(case, b'{"build":"C","ingress":"onion"}'),
            )

        def close(self):
            closed.append(1)

    ready.__globals__["time"] = SimpleNamespace(monotonic=lambda: elapsed, sleep=wait)
    ready.__globals__["HTTPConnection"] = Connection
    process = SimpleNamespace(poll=lambda: 1 if case == "exit" else None)
    if case == "late":
        ready(process)
        assert 6 <= elapsed < 6.2 and len(requests) == 1
    elif case in ("exit", "never", "paused"):
        error = "ShopStopped" if case == "exit" else "ShopNotListening"
        with pytest.raises(transport_module[error]):
            ready(process)
        assert not requests
        if case == "exit":
            assert not attempts
        if case == "never":
            assert 15 <= elapsed < 15.1 and all(t < 15 for t in attempts)
        if case == "paused":
            assert len(attempts) == 1
    else:
        with pytest.raises((OSError, ValueError, RuntimeError)):
            ready(process)
        assert len(attempts) == len(requests) == 1
    assert len(closed) == len(attempts)


@pytest.mark.parametrize(
    ("error", "stage"),
    [
        ("ShopStopped", "работа процесса MyShop"),
        ("ShopNotListening", "открытие порта MyShop"),
        ("TimeoutError", "ответ /health при запуске MyShop"),
    ],
)
def test_private_origin_failure_stops_before_visits_and_hides_details(
    transport_module, error, stage, capsys
):
    import sys
    from contextlib import nullcontext

    env = transport_module["main"].__globals__
    exits = []
    server = SimpleNamespace(terminate=lambda: exits.append(1))

    def stop(_):
        raise env.get(error, TimeoutError)("private-onion-client")

    env.update(
        sys=SimpleNamespace(executable="python", addaudithook=lambda *_: None, stderr=sys.stderr),
        _isolated=lambda: None,
        start_network=lambda _: None,
        subprocess=SimpleNamespace(DEVNULL=-3, Popen=lambda *a, **kw: nullcontext(server)),
        _shop_ready=stop,
        _ready=lambda: pytest.fail("Unexpected onion visit"),
    )
    assert env["main"]() == 2 and exits == [1]
    result = capsys.readouterr()
    assert not result.out and stage in result.err and "private-onion-client" not in result.err


@pytest.mark.parametrize("stage", ["init", "bootstrap"])
def test_chutney_memory_setting_stays_inside_the_private_network(transport_module, stage):
    launch = transport_module["start_network"]
    calls = []
    source = {"CHUTNEY_DATA_DIR": "/tmp/ct", "MALLOC_MMAP_THRESHOLD_": "4194304"}
    launch.__globals__["os"] = SimpleNamespace(environ=source.copy())
    launch.__globals__["subprocess"] = SimpleNamespace(
        DEVNULL=-3, run=lambda args, **opts: calls.append((args, opts))
    )
    launch(stage)
    ((args, opts),) = calls
    assert args == ["/opt/chutney/chutney", stage] + (
        ["--net", "hs-v3-min"] if stage == "init" else []
    )
    assert launch.__globals__["os"].environ == source
    assert opts.get("env") == source | {"MALLOC_MMAP_THRESHOLD_": "131072"}
    assert opts["cwd"] == "/tmp" and opts["check"] is True
    assert opts["stdout"] == opts["stderr"] == -3


def test_bootstrap_waits_only_for_initial_signal(monkeypatch):
    import runpy
    import sys

    from examples.myshop.live import check_shop

    clock = []
    frames = []
    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(
        sys.modules, "journey", SimpleNamespace(read=lambda: frames.pop(0), visit=None)
    )
    module = runpy.run_path(str(private_lab.HERE / "onion/stream_check.py"))
    sample = module["sample"]
    sample.__globals__["time"] = SimpleNamespace(sleep=clock.append)
    state = dict(scope=module["SCOPE"], invalid=0, gaps=0, discarded=0, groups=0)
    wait = dict(state=state, delivery="waiting", storage_ok=True, partial=0)
    frames.extend([wait] * 4 + [wait | {"delivery": "live"}])
    assert sample(0) == state and len(clock) == 4
    for change in (
        {"storage_ok": False},
        {"partial": 1},
        {"delivery": "degraded"},
        {"delivery": "stale"},
        {"state": state | {"gaps": 1}},
        {"state": state | {"groups": 1}},
    ):
        frames.append(wait | change)
        with pytest.raises(ValueError):
            sample(0)
    frames.append(wait)
    with pytest.raises(ValueError):
        sample(1)
    assert len(clock) == 4
    frames.extend([wait] * 60)
    with pytest.raises(ValueError, match="Incomplete observation"):
        sample(0)
    assert len(clock) == 64 and not frames


def exercise_fixture(monkeypatch, *, metric="latency", spike=(), fail=(), missing=(), truncated=()):
    """Drive the isolated client against the real model without clocks or Docker."""
    import runpy
    import sys

    from examples.myshop.live import check_shop

    state = State(scope=ONION_SCOPE)
    calls = []

    def health(path):
        calls.append(path)
        return None, b'{"build":"C","ingress":"onion"}'

    def visit(catalog, *, first, ingress):
        assert first == (state.groups == 0) and ingress == "onion"
        actions = ["home"] * 2 + ["catalog"] * catalog + ["session"] * (13 - catalog)
        actions += ["login", "checkout", "orders", "export", "logout"]
        number = state.groups + 1
        if number in missing:
            raise TimeoutError("Do not retain raw data")
        if number in truncated:
            from http.client import IncompleteRead

            raise IncompleteRead(b"private-do-not-copy")
        ms = 100 if metric in ("latency", "both") and number in spike else 7
        duration = 0.53 if metric in ("pace", "both") and number in spike else 3.8
        events = [
            Event(action=a, status=500 if number in fail else 200, upstream=True, elapsed_ms=ms)
            for a in actions
        ]
        state.score(measure(events, duration), 100 + state.groups, continuous=True)

    def guard(orders=False):
        actions = ["orders"] * (7 if orders else 1) + ["checkout"] * (7 if orders else 1)
        actions += ["export"] * (20 - len(actions))
        events = [
            Event(
                action=a,
                status=429 if i < 2 else 403 if i < (11 if orders else 8) else 200,
                upstream=i >= 2,
                elapsed_ms=7,
            )
            for i, a in enumerate(actions)
        ]
        if orders:
            state.paused_order_reads = state.paused_checkouts = 1
        else:
            state.paused_exports = 2
        state.score(measure(events, 16), 100 + state.groups, continuous=True)
        return valid()["order_cooldown" if orders else "cooldown"]

    def read():
        return dict(
            state=state.model_dump(), delivery="live", storage_ok=True, partial=0, sequenced=True
        )

    monkeypatch.setattr(check_shop, "ONION", True)
    monkeypatch.setattr(check_shop, "request", health)
    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(sys.modules, "journey", SimpleNamespace(visit=visit, read=read))
    monkeypatch.setitem(
        sys.modules,
        "safety",
        SimpleNamespace(
            cooldown=guard, order_cooldown=lambda: guard(True), guard_mode=lambda: True
        ),
    )
    module = runpy.run_path(str(private_lab.HERE / "onion/stream_check.py"))
    exercise = module["exercise"]
    exercise.__globals__["Path"] = lambda _: SimpleNamespace(read_text=lambda: "512")
    exercise.__globals__["time"] = SimpleNamespace(sleep=lambda _: None)
    result = exercise()
    assert calls == ["/health"] * 10
    return state, result


@pytest.mark.parametrize("metric", ["latency", "pace"])
@pytest.mark.parametrize(
    "spike,groups,held",
    [
        ([], 9, 0),
        ([1], 10, 1),
        ([5], 10, 1),
        ([8], 10, 0),
        ([9], 11, 0),
        ([1, 5, 6, 11], 13, 3),
        ([5, 6, 7, 8, 9, 13, 14, 15, 16], 18, 5),
    ],
)
def test_only_genuine_additional_visits_complete_the_same_trial(
    monkeypatch, tmp_path, metric, spike, groups, held
):
    state, result = exercise_fixture(monkeypatch, metric=metric, spike=spike)
    assert state.groups == groups + 2 and state.active == state.initial
    assert state.alerts == 2 and state.learned == 5 and state.excluded == groups - 3
    assert result["total_requests"] == 20 * (groups + 2)
    assert result["requests"] == 20 * groups and result["groups"] == groups
    assert result["phases"].count("outlier") == held
    assert result["phases"][-2:] == ["recovering", "recovered"]
    assert result["phases"].count("alert") + result["phases"].count("outlier") == len(spike) + 1
    evidence(tmp_path, result)
    html = (tmp_path / "onion-traffic.html").read_text()
    assert f"заказов — {groups + 2}" in html
    assert "elapsed" not in html
    total = result["phases"].count("alert") - 1
    if total:
        assert result["timing"] == dict(pace=0, latency=0, both=0) | {metric: total}
    else:
        assert "timing" not in result
    assert "elapsed" not in (tmp_path / "onion-traffic.json").read_text()


@pytest.mark.parametrize("metric", ["latency", "pace"])
@pytest.mark.parametrize(
    "kw,reason,step,groups",
    [
        (dict(spike=range(5, 11)), "outlier", "learning", 10),
        (dict(spike=range(8, 14)), "timing", "recognition", 13),
        (dict(spike=[1, 5, 10, 12, 14]), "timing", "recognition", 15),
        (dict(spike=[1], fail=[6]), "mismatch", "counts", 6),
        (dict(spike=[9], fail=[10]), "mismatch", "counts", 10),
        (dict(spike=[1], missing=[6]), "timeout", "visit", 5),
        (dict(truncated=[9]), "transport", "visit", 8),
    ],
)
def test_failed_extra_visits_are_terminal_and_anonymous(
    monkeypatch, tmp_path, metric, kw, reason, step, groups
):
    state, result = exercise_fixture(monkeypatch, metric=metric, **kw)
    assert state.groups == groups
    if reason == "outlier":
        assert state.active is None and state.excluded == 6
    if reason == "timing":
        assert state.open_alert and state.alerts == 1 and state.active == state.initial
    expected = {"stage": step, "cause": reason, "groups": groups}
    if reason == "timing":
        n = sum(row.phase == "alert" for row in state.history[-6:])
        assert 3 <= n <= 6
        expected["timing"] = dict(pace=0, latency=0, both=0) | {metric: n}
    assert result == expected
    assert Incomplete.model_validate(result).model_dump() == result
    with pytest.raises(ValueError):
        evidence(tmp_path, result)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "prefix, tail",
    [
        (["outlier"] * 6, []),
        ([], ["alert"] * 5),
        ([], ["recovering"]),
        ([], ["watch"]),
        ([], ["excluded"]),
        (["normal"], []),
        (["ready"], []),
        ([], ["recovered"]),
    ],
)
def test_adjusting_the_denominator_alone_cannot_validate_wrong_phases(tmp_path, prefix, tail):
    data = valid()
    phases = prefix + data["phases"][:-2] + tail + data["phases"][-2:]
    n = len(phases)
    data.update(
        phases=phases, groups=n, excluded=n - 5, requests=20 * n, total_requests=20 * (n + 2)
    )
    with pytest.raises(ValueError):
        evidence(tmp_path, data)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("ingress, interval", [("web", 0.025), ("onion", 0.2)])
def test_fixed_read_mix_and_spacing(monkeypatch, ingress, interval):
    import runpy
    import sys
    from contextlib import nullcontext

    from examples.myshop.live import check_shop

    calls, intervals = [], []

    def request(path):
        calls.append(path)
        return None, b'[{"id":7}]' if path == "/api/products" else b'{"role":null}'

    def order(role, product, build, entry):
        assert (role, product, build, entry) == ("manager", {"id": 7}, "C", ingress)
        return {"decision": "allow"}

    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setattr(check_shop, "request", request)
    monkeypatch.setattr(check_shop, "check_role", order)
    monkeypatch.setattr(check_shop, "public_reads", lambda _entry: nullcontext(request))
    monkeypatch.setitem(sys.modules, "control", SimpleNamespace(measure_all=None))
    visit = runpy.run_path(str(private_lab.HERE / "traffic/journey.py"))["visit"]
    visit.__globals__["time"] = SimpleNamespace(sleep=intervals.append)
    for count in (10, 1):
        calls.clear()
        intervals.clear()
        visit(count, ingress=ingress)
        assert calls == ["/"] * 2 + ["/api/products"] * count + ["/api/me"] * (13 - count)
        assert intervals == [interval] * 15


@pytest.mark.parametrize(
    "case",
    [
        "normal",
        "early_close",
        "disconnect",
        "read_error",
        "changed_socket",
        "forbidden",
        "proxy",
        "connect_error",
        "wrong_origin",
    ],
)
def test_one_connection_for_public_onion_reads_only(monkeypatch, case):
    import runpy
    import sys

    from examples.myshop.live import check_shop

    opened, paths, closed, orders = [], [], [], []

    class Fixed:
        def __init__(self):
            opened.append(1)
            self.sock = None
            self.auto_open = True

        def connect(self):
            assert not self.sock
            if case == "connect_error":
                raise TimeoutError()
            self.sock = object()

        def request(self, method, path, body=None, headers=None):
            assert self.sock and not self.auto_open
            assert method == "GET" and not headers and body is None
            paths.append(path)

        def getresponse(self):
            def read():
                if len(paths) == 8:
                    if case == "disconnect":
                        self.sock = None
                    if case == "changed_socket":
                        self.sock = object()
                    if case == "read_error":
                        raise ConnectionResetError()
                if paths[-1] == "/api/products":
                    return b'[{"id":7}]'
                return b'{"role":null}'

            return SimpleNamespace(
                status=403 if case == "forbidden" else 200,
                headers={} if case == "proxy" else {"X-Panicless-Proxy": "modsecurity-crs/4.32.0"},
                will_close=case == "early_close" or len(paths) == 15,
                read=read,
            )

        def close(self):
            self.sock = None
            closed.append(1)

    def checkout(role, product, build, ingress):
        assert closed == [1] and len(paths) == 15
        orders.append((role, product, build, ingress))
        return {"decision": "allow"}

    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(sys.modules, "control", SimpleNamespace(measure_all=None))
    monkeypatch.setattr(check_shop, "LAB", False)
    monkeypatch.setattr(check_shop, "ONION", case != "wrong_origin")
    monkeypatch.setattr(check_shop, "connection", Fixed)
    monkeypatch.setattr(check_shop, "check_role", checkout)
    visit = runpy.run_path(str(private_lab.HERE / "traffic/journey.py"))["visit"]
    visit.__globals__["time"] = SimpleNamespace(sleep=lambda _: None)
    if case == "normal":
        visit(10, ingress="onion")
        assert orders == [("manager", {"id": 7}, "C", "onion")]
        assert paths == ["/"] * 2 + ["/api/products"] * 10 + ["/api/me"] * 3
    else:
        error = ValueError if case in ("forbidden", "wrong_origin", "proxy") else OSError
        with pytest.raises(error):
            visit(10, ingress="onion")
        assert not orders
        expected = {
            "wrong_origin": 0,
            "connect_error": 0,
            "disconnect": 8,
            "changed_socket": 8,
            "read_error": 8,
        }
        assert len(paths) == expected.get(case, 1)
    assert opened == closed == ([] if case == "wrong_origin" else [1])


def test_onion_prepare_checks_the_listener_and_rejects_training_data(monkeypatch):
    import runpy
    import sys

    from examples.myshop.live import check_shop

    idle = dict(scope=ONION_SCOPE, invalid=0, gaps=0, discarded=0, groups=0, active=None)
    monitor = dict(state=idle, delivery="live", storage_ok=True, partial=0)
    calls = []

    def request(path):
        calls.append(path)
        return None, b'{"build":"C","ingress":"web"}'

    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setattr(check_shop, "ONION", True)
    monkeypatch.setattr(check_shop, "request", request)
    monkeypatch.setitem(sys.modules, "journey", SimpleNamespace(read=lambda: monitor, visit=None))
    prepare = runpy.run_path(str(private_lab.HERE / "onion/stream_check.py"))["prepare"]
    prepare.__globals__["time"] = SimpleNamespace(sleep=lambda _: None)
    with pytest.raises(ValueError):
        prepare()
    assert calls == ["/health"]

    def nonempty(path):
        monitor["state"] = idle | {"groups": 1}
        return None, b'{"build":"C","ingress":"onion"}'

    prepare.__globals__["request"] = nonempty
    with pytest.raises(ValueError):
        prepare()


@pytest.mark.parametrize(
    "stage,groups,cause",
    [
        ("learning", 9, "timing"),
        ("recognition", 8, "timing"),
        ("recognition", 5, "outlier"),
        ("learning", 4, "outlier"),
        ("recognition", 9, "outside"),
    ],
)
def test_onion_failure_cause_must_match_stage(stage, groups, cause):
    with pytest.raises(ValueError):
        Incomplete.model_validate(dict(stage=stage, cause=cause, groups=groups))


@pytest.mark.parametrize(
    "signals, expected",
    [
        ([[], ["latency"]], "timing"),
        ([["pace"], ["latency"]], "timing"),
        ([["latency"], ["session"]], "mismatch"),
        ([[], []], "mismatch"),
    ],
)
def test_unexpected_changes_cannot_be_explained_away(monkeypatch, signals, expected):
    import runpy
    import sys

    from examples.myshop.live import check_shop

    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(sys.modules, "journey", SimpleNamespace(read=None, visit=None))
    reason = runpy.run_path(str(private_lab.HERE / "onion/stream_check.py"))["recovery_cause"]
    history = [dict(changes=[{"metric": "catalog"}])]
    history.extend(dict(changes=[dict(metric=k) for k in pair]) for pair in signals)
    assert reason(history) == expected


def test_recovery_signals_separate_overlapping_causes(monkeypatch, tmp_path):
    state, result = exercise_fixture(monkeypatch, metric="both", spike=[8, 10])
    assert state.alerts == 2 and result["groups"] == 12
    assert result["timing"] == dict(pace=0, latency=0, both=2)
    evidence(tmp_path, result)
    assert "Оба показателя — 2" in (tmp_path / "onion-traffic.html").read_text()
    for changes in (
        {"both": 1},
        {"both": 3},
        {"both": True},
        {"pace": -1},
        {"latency": 0.0},
        {"raw": 44},
    ):
        with pytest.raises(ValueError):
            evidence(tmp_path, result | dict(timing=result["timing"] | changes))


@pytest.mark.parametrize(
    "data",
    [
        dict(pace=3, latency=1, both=3),
        dict(pace=2, latency=0, both=0),
        dict(pace=False, latency=6, both=0),
        dict(pace=1, latency=1, both=1, value=20),
        None,
    ],
)
def test_invalid_or_inconsistent_timing_summary_is_rejected(data):
    common = dict(groups=13, stage="recognition", cause="timing")
    with pytest.raises(ValueError):
        Incomplete.model_validate(common | dict(timing=data))
    with pytest.raises(ValueError):
        Incomplete.model_validate(
            common | dict(cause="mismatch", timing=dict(pace=4, latency=1, both=1))
        )
    with pytest.raises(ValueError):
        Incomplete.model_validate(common)
