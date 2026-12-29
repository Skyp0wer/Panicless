"""Static discovery is an owner-reviewed draft. A shadow hit is not a block."""

import json
from pathlib import Path

import pytest

from panicless.stack.compose import Deployment
from panicless.stack.discovery import MAX_AGE, assess, extract
from panicless.stack.mode import Policy, declarations, initial
from panicless.stack.routes import Bindings
from panicless.stack.settings import Installation, Origin, SetupError
from panicless.stream.model import State
from panicless.stream.monitor import Monitor
from panicless.stream.survey import Observed, Survey

FIX = Path(__file__).resolve().parents[1] / "examples/integrations/booking/routes.json"
PREFIX = b"<14>Jan  1 00:00:00 panicless: v2|"


@pytest.fixture
def config():
    return Installation(
        instance="1" * 32,
        project="booking",
        listeners={"web": {}, "onion": {}},
        application=Origin(upstream="http://booking:8000", network="booking-private"),
        bindings=Bindings.read(FIX),
    )


def monitor(config):
    m = Monitor(State(scope=config.scope("web")), 100)
    for n, (event, extra) in enumerate(
        (
            ("pnone|200|1", "0.0.u.0"),
            ("export|200|1", "5.1.a.0"),
            ("export|403|1", "5.2.d.0"),
            ("export|403|1", "5.2.d.0"),
            ("export|403|1", "5.2.d.2"),
            ("export|403|1", "5.2.d.3"),
        ),
        1,
    ):
        m.receive(PREFIX + f"{event}|0.100|{n};l.0.{extra}".encode(), 100)
    return m


def test_openapi_is_not_a_network_client(tmp_path):
    source = tmp_path / "spec.json"
    target = tmp_path / "bindings.json"
    source.write_text(
        json.dumps(
            {
                "openapi": "3.1.0",
                "servers": [{"url": "https://private.invalid"}],
                "paths": {
                    "/users/{id}": {"get": {"operationId": "secret.id"}},
                    "/private": {"$ref": "file:///dummy"},
                    "/orders/123": {"get": {}},
                    "/health": {"get": {}},
                    "/orders": {
                        "get": {"operationId": "list.orders", "example": "private"},
                        "post": {"operationId": "not a local label", "security": [{"admin": []}]},
                    },
                    "/orders/export": {
                        "get": {"operationId": "app.export", "roles": {"admin": "allow"}}
                    },
                    "/ref": {"get": {"$ref": "https://private.invalid"}},
                },
            }
        )
    )
    result = extract(source, target)
    assert result == dict(ok=True, kind="discover", routes=3, skipped=5, activated=False)
    assert "private" not in target.read_text() and "admin" not in target.read_text()
    assert [r.action for r in Bindings.read(target).routes] == ["list", "write", "export"]
    assert all(not r.roles for r in Bindings.read(target).routes)
    with pytest.raises(FileExistsError):
        extract(source, target)


@pytest.mark.parametrize(
    "data",
    [
        b"[]",
        b"{}",
        b'{"openapi":"3.0.0","paths":[]}',
        b'{"openapi":"3.0.0","paths":{"/x":{"GET":{},"GET":{}}}}',
        b'{"openapi":"3.0.0","paths":{"/x/{id}":{"get":{}}}}',
        b'{"openapi":"3.0.0","paths":{"/a":{"get":{"operationId":"a"}},"/b":{"post":{"operationId":"a"}}}}',
    ],
)
def test_bad_input_never_publishes(tmp_path, data):
    p = tmp_path / "openapi"
    target = tmp_path / "out"
    p.write_bytes(data)
    with pytest.raises((ValueError, SetupError)):
        extract(p, target)
    assert not target.exists()


def test_explicit_approval_identity_and_range(config):
    m = monitor(config)
    s = m.snapshot(101)
    assert s.mode == "learn" and s.total == 5
    recommendation = assess(config, "web", s, "protect")
    assert recommendation["approved"] == [5] and recommendation["review"]
    exported = recommendation["operations"][-1]
    assert exported["roles"] == {"operator": 1, "viewer": 4}
    assert exported["would_pause"] == 1 and exported["unsafe"] == 0 and exported["paused"] == 0
    strict = assess(config, "web", s, "strict")
    assert strict["operations"][-1]["would_pause"] == 2
    assert strict["review"] != recommendation["review"]
    m.receive(PREFIX + b"export|403|1|0.100|7;l.0.5.2.d.3", 102)
    assert assess(config, "web", m.snapshot(102), "protect")["review"] != recommendation["review"]
    with pytest.raises(ValueError):
        assess(config, "onion", s, "protect")
    with pytest.raises(ValueError):
        assess(config.model_copy(update={"project": "different"}), "web", s, "protect")
    assert assess(config, "web", m.snapshot(200), "protect")["review"] is None


@pytest.mark.parametrize(
    ("frame", "reason"),
    [
        (b"export|200|1|0.010|7;l.0.5.1.a.3", "possible_false_positive"),
        (b"export|500|1|0.010|7;l.0.5.0.u.3", "possible_false_positive"),
        (b"export|200|1|0.010|7;l.0.5.2.x.0", "role_conflict"),
        (b"export|403|1|0.010|7;l.0.5.1.x.3", "role_conflict"),
        (b"export|403|1|0.010|7;o.0.5.2.d.0", "learning_off"),
        (b"export|403|1|0.010|9;l.0.5.2.d.0", "unreliable"),
    ],
)
def test_no_unsafe_recommendation(config, frame, reason):
    m = monitor(config)
    m.receive(PREFIX + frame, 105)
    for mode in ("protect", "strict"):
        result = assess(config, "web", m.snapshot(105), mode)
        assert not result["review"] and result["operations"][-1]["reason"] == reason


def test_live_mode_change_invalidates_approval_but_preserves_observations(config):
    m = monitor(config)
    assert assess(config, "web", m.snapshot(105), "protect")["review"]
    m.receive(PREFIX + b"pnone|200|1|0.020|7;s.1.0.0.u.0", 106)
    m.receive(PREFIX + b"pnone|200|1|0.020|8;l.0.0.0.u.0", 107)
    s = m.snapshot(107)
    assert s.state.survey.recovering == 20
    assert sum(s.state.survey.hours) == s.total == 5
    assert s.state.discarded == 5 and not s.state.gaps
    assert not assess(config, "web", s, "protect")["review"]


def test_shadow_expires_and_is_never_an_access_grant(config):
    m = monitor(config)
    later = 101 + MAX_AGE
    m.receive(PREFIX + b"pnone|200|1|0.020|7;l.0.0.0.u.0", later)
    result = assess(config, "web", m.snapshot(later), "protect")
    assert not result["review"]
    assert result["operations"][-1]["reason"] == "unreliable"
    assert result["operations"][-1]["paused"] == 0


@pytest.mark.parametrize(
    "suffix",
    [
        b"p.0.1.0.b.0",
        b"l.0.1.0.d.0",
        b"o.0.1.1.d.1",
        b"l.5.1.1.d.0",
        b"l.0.0.1.d.0",
        b"l.0.5.1.a.0",
        b"l.0.5.17.d.0",
        b"l.0.129.1.d.0",
        b"cookie",
        b"l.0.5.1.d.7",
    ],
)
def test_tainted_metadata_is_not_a_session_or_decision(config, suffix):
    m = monitor(config)
    m.receive(PREFIX + b"export|403|1|0.100|7;" + suffix, 102)
    s = m.snapshot(102)
    assert s.delivery == "degraded" and s.state.invalid == 1
    assert sum(s.state.survey.hours) == 5 and not assess(config, "web", s, "protect")["review"]


def test_observe_counts_while_frozen(config):
    m = Monitor(State(scope=config.scope("web")), 0)
    for n in range(1, 151):
        m.receive(PREFIX + f"catalog|200|1|0.100|{n};o.0.2.0.u.0".encode(), 3600)
    s = m.snapshot(3600)
    assert s.total == 150 and s.state.groups == 0 and not s.state.initial
    assert s.state.survey.hours[1] == 150 and sum(s.state.survey.hours) == 150
    assert s.state.survey.actions["2"].total == 150
    assert State.model_validate_json(s.state.model_dump_json()) == s.state


def test_non_export_and_empty_policies_cannot_be_authorized(config):
    for mode in ("protect", "strict"):
        for bad in ([], [1], [2], [3], [4], [6]):
            with pytest.raises(ValueError):
                Policy(mode=mode, approved=bad, review="d" * 20 if bad else None).check(config)
        Policy(mode=mode, approved=[5], review="d" * 20).check(config)
    assert initial(config) == Policy(mode="learn")
    assert [key for key, op in declarations(config)["routes"].items() if op["eligible"]] == [
        "GET:/reservations/export"
    ]
    with pytest.raises(ValueError):
        Policy(mode="learn", approved=[5], review="d" * 20)
    images = {"gateway": "a" * 64, "observer": "b" * 64}
    with pytest.raises(ValueError):
        Deployment(
            config=config,
            images=images,
            builds=images,
            policies={"web": Policy(mode="strict", approved=[2], review="d" * 20)},
        )


def test_tampered_checkpoint_cannot_supply_a_recommendation():
    with pytest.raises(ValueError):
        Survey(actions={"1": Observed(total=1)})
    with pytest.raises(ValueError):
        Observed(total=2, roles={"1": 1}, denied=2)
    with pytest.raises(ValueError):
        Observed(total=2, protect={"stopped": 1, "unsafe": 2})


def test_clean_recovery_needs_new_examples(config):
    m = monitor(config)
    m.receive(PREFIX + b"pnone|200|1|0.010|8;l.0.0.0.u.0", 104)
    for n in range(9, 29):
        m.receive(PREFIX + f"catalog|200|1|0.010|{n};l.0.2.0.u.0".encode(), 105)
    assert not assess(config, "web", m.snapshot(105), "protect")["review"]
    m.receive(PREFIX + b"export|200|1|0.010|29;l.0.5.1.a.0", 106)
    assert not assess(config, "web", m.snapshot(106), "protect")["review"]
    m.receive(PREFIX + b"export|403|1|0.010|30;l.0.5.2.d.3", 106)
    assert assess(config, "web", m.snapshot(106), "protect")["review"]


def test_fresh_continuous_but_no_new_shadow_facts(config):
    m = monitor(config)
    for n in range(1, 125):
        m.receive(PREFIX + f"pnone|200|1|0.010|{n + 6};l.0.0.0.u.0".encode(), 100 + 30 * n)
    result = assess(config, "web", m.snapshot(100 + 30 * 124), "protect")
    assert result["operations"][-1]["reason"] == "expired" and not result["review"]


def test_restart_preserves_history_but_expires_recommendation(config):
    m = monitor(config)
    assert assess(config, "web", m.snapshot(101), "protect")["review"]
    saved = State.model_validate_json(m.state.model_dump_json())
    assert not saved.groups and not saved.discarded and not saved.gaps
    restarted = Monitor.for_datagrams(saved, 105)
    assert restarted.state.gaps == 1
    assert restarted.dirty and saved.survey.recovering == 20
    assert saved.survey.actions["5"].allowed == 1
    assert not saved.survey.actions["5"].fresh_allow
    restarted.receive(PREFIX + b"pnone|200|1|0.010|1;l.0.0.0.u.0", 105)
    assert not assess(config, "web", restarted.snapshot(105), "protect")["review"]
    for n in range(2, 22):
        restarted.receive(PREFIX + f"catalog|200|1|0.010|{n};l.0.2.0.u.0".encode(), 106)
    assert not assess(config, "web", restarted.snapshot(106), "protect")["review"]
    restarted.receive(PREFIX + b"export|200|1|0.010|22;l.0.5.1.a.0", 107)
    restarted.receive(PREFIX + b"export|403|1|0.010|23;l.0.5.2.d.3", 107)
    assert assess(config, "web", restarted.snapshot(107), "protect")["review"]
