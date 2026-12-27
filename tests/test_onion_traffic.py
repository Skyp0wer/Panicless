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


@pytest.mark.parametrize("metric", ["latency", "pace"])
def test_warmup_outlier_reports_the_complete_group_and_stops(monkeypatch, tmp_path, metric):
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
        assert state.groups < 5 and catalog == 10
        actions = ["home"] * 2 + ["catalog"] * catalog + ["session"] * (13 - catalog)
        actions += ["login", "checkout", "orders", "export", "logout"]
        # The same successful actions can arrive with a single atypical timing sample.
        ms = 94 if metric == "latency" and first else 7
        duration = 0.53 if metric == "pace" and first else 2.4
        events = [Event(action=a, status=200, upstream=True, elapsed_ms=ms) for a in actions]
        state.score(measure(events, duration), 100 + state.groups, continuous=True)

    monkeypatch.setattr(check_shop, "ONION", True)
    monkeypatch.setattr(check_shop, "request", health)
    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(
        sys.modules,
        "journey",
        SimpleNamespace(
            visit=visit,
            read=lambda: dict(
                state=state.model_dump(), delivery="live", storage_ok=True, partial=0
            ),
        ),
    )
    module = runpy.run_path(str(private_lab.HERE / "onion/stream_check.py"))
    exercise = module["exercise"]
    exercise.__globals__["Path"] = lambda _: SimpleNamespace(read_text=lambda: "512")
    exercise.__globals__["time"] = SimpleNamespace(sleep=lambda _: None)
    result = exercise()
    assert calls == ["/health"] * 10
    assert state.groups == 5 and state.history[0].phase == "outlier"
    assert state.excluded == 1 and state.active is None
    assert result == {"stage": "learning", "cause": "outlier", "groups": 5}
    assert Incomplete.model_validate(result).model_dump() == result
    with pytest.raises(ValueError):
        evidence(tmp_path, result)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("ingress, interval", [("web", 0.025), ("onion", 0.2)])
def test_fixed_read_mix_and_spacing(monkeypatch, ingress, interval):
    import runpy
    import sys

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
    monkeypatch.setitem(sys.modules, "control", SimpleNamespace(measure_all=None))
    visit = runpy.run_path(str(private_lab.HERE / "traffic/journey.py"))["visit"]
    visit.__globals__["time"] = SimpleNamespace(sleep=intervals.append)
    for count in (10, 1):
        calls.clear()
        intervals.clear()
        visit(count, ingress=ingress)
        assert calls == ["/"] * 2 + ["/api/products"] * count + ["/api/me"] * (13 - count)
        assert intervals == [interval] * 15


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


@pytest.mark.parametrize("group", [8, 9])
@pytest.mark.parametrize("metric", ["latency", "pace"])
def test_timing_during_onion_recovery_is_incomplete_and_anonymous(monkeypatch, group, metric):
    import runpy
    import sys

    from examples.myshop.live import check_shop

    state = State(scope=ONION_SCOPE)

    def visit(catalog, *, first, ingress):
        assert first == (state.groups == 0) and ingress == "onion"
        actions = ["home"] * 2 + ["catalog"] * catalog + ["session"] * (13 - catalog)
        actions += ["login", "checkout", "orders", "export", "logout"]
        changed = state.groups + 1 == group
        ms = 140 if metric == "latency" and changed else 9
        duration = 0.71 if metric == "pace" and changed else 3.8
        events = [Event(action=a, status=200, upstream=True, elapsed_ms=ms) for a in actions]
        state.score(measure(events, duration), 100 + state.groups, continuous=True)

    monkeypatch.setattr(check_shop, "ONION", True)
    monkeypatch.setitem(sys.modules, "check_shop", check_shop)
    monkeypatch.setitem(
        sys.modules,
        "journey",
        SimpleNamespace(
            visit=visit,
            read=lambda: dict(
                state=state.model_dump(), delivery="live", storage_ok=True, partial=0
            ),
        ),
    )
    exercise = runpy.run_path(str(private_lab.HERE / "onion/stream_check.py"))["exercise"]
    exercise.__globals__["Path"] = lambda _: SimpleNamespace(read_text=lambda: "512")
    exercise.__globals__["prepare"] = lambda: None
    result = exercise()
    assert state.groups == 9 and state.open_alert and state.active == state.initial
    assert state.history[group - 1].changes[0].metric == metric
    assert result == {"stage": "recognition", "cause": "timing", "groups": 9}
    assert Incomplete.model_validate(result).model_dump() == result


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
