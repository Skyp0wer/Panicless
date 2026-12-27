"""Synthetic session continuity under the full policy, with counts independent of the client."""

import json
from email.message import Message
from types import SimpleNamespace

import pytest

from bench import ordinary
from examples.myshop.live.check_shop import fresh_session


@pytest.mark.parametrize("kind", ["current", "legacy", "uppercase", "short", "duplicate", "other"])
def test_new_demo_sessions_have_canonical_shape(kind):
    headers = Message()
    value = {"legacy": "x" * 43, "uppercase": "A" * 64, "short": "a" * 63}.get(kind, "abcd0123" * 8)
    name = "other" if kind == "other" else "myshop_session"
    headers["Set-Cookie"] = f"{name}={value}; HttpOnly"
    if kind == "duplicate":
        headers["Set-Cookie"] = f"{name}={value}; HttpOnly"
    response = SimpleNamespace(headers=headers)
    if kind == "current":
        assert fresh_session(response) == f"myshop_session={value}"
    else:
        with pytest.raises(ValueError):
            fresh_session(response)


def receipts(blocked=False):
    statuses = [200, 201, 200, 200] * 2
    if blocked:
        statuses[-3:] = [403] * 3
    client = dict(arrivals=5 if blocked else 8, statuses=statuses)
    traces, records = [], []
    for i, status in enumerate(statuses):
        tx = f"{i:032x}"
        traces.append(
            dict(
                op="",
                tx=tx,
                evidence="",
                status=status,
                upstream="" if status == 403 else str(status),
            )
        )
        records.append(
            dict(
                transaction=dict(
                    unique_id=tx,
                    messages=[],
                    is_interrupted=status == 403,
                    response=dict(http_code=status),
                )
            )
        )
    return client, traces, records


def reconcile(client, traces, records):
    return ordinary.reconcile(
        json.dumps(client),
        "\n".join(map(json.dumps, traces)),
        "\n".join(map(json.dumps, records)),
    )


@pytest.mark.parametrize("blocked", [True, False])
def test_one_failed_journey_counts_as_one_even_when_three_steps_fail(monkeypatch, blocked):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    data = reconcile(*receipts(blocked))
    assert data["visits"] == 2
    assert data["receipts"] == 8
    assert data["complete_visits"] == (1 if blocked else 2)
    assert data["arrivals"] == (5 if blocked else 8)
    assert data["unexpected"] == (3 if blocked else 0)
    assert data["failures"] == (
        [
            dict(role="manager", step=step, status=403, source="gateway", count=1)
            for step in ("checkout", "session", "logout")
        ]
        if blocked
        else []
    )


@pytest.mark.parametrize(
    "issue",
    [
        "missing",
        "duplicate",
        "inconsistent",
        "arrivals",
        "upstream",
        "http",
        "length",
        "extra",
        "type",
        "trace",
    ],
)
def test_missing_or_unrelated_evidence_is_incomplete(monkeypatch, issue):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    raw, traces, records = receipts()
    if issue == "missing":
        records.pop()
    elif issue == "duplicate":
        records[-1] = records[0]
    elif issue == "inconsistent":
        records[-1]["transaction"]["response"]["http_code"] = 403
    elif issue == "arrivals":
        raw["arrivals"] -= 1
    elif issue == "upstream":
        traces[-1]["upstream"] = ""
    elif issue == "http":
        raw["statuses"][-1] = 401
    elif issue == "length":
        raw["statuses"].pop()
    elif issue == "extra":
        raw["private"] = "do not save"
    elif issue == "type":
        raw["statuses"][0] = "200"
    elif issue == "trace":
        traces[-1] = traces[0]
    with pytest.raises(ValueError):
        reconcile(raw, traces, records)


def test_refusals_by_origin_are_separate(monkeypatch):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    raw, traces, records = receipts()
    raw["statuses"][1] = 401
    traces[1].update(status=401, upstream="401")
    records[1]["transaction"]["response"]["http_code"] = 401
    data = reconcile(raw, traces, records)
    assert data["failures"] == [
        dict(role="viewer", step="checkout", status=401, source="app", count=1)
    ]
    assert data["complete_visits"] == 1 and data["arrivals"] == 8


@pytest.mark.parametrize("stage", ["run", "batch"])
def test_ordinary_visits_never_fall_back_to_existing_shop(stage, monkeypatch, tmp_path):
    monkeypatch.setattr(ordinary, "reference", lambda: pytest.fail("Unexpected Docker access"))
    with pytest.raises(ValueError):
        if stage == "run":
            ordinary.run(1, tmp_path / "unexpected.json")
        else:
            ordinary.batch({})
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("issue", ["early", "incomplete", "changed"])
def test_first_failed_batch_is_not_retried(monkeypatch, tmp_path, issue):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    monkeypatch.setattr(ordinary.isolated, "LIVE", SimpleNamespace(get=lambda: True))
    refs = iter([{}, {} if issue != "changed" else {"new": 1}])
    monkeypatch.setattr(ordinary, "reference", lambda: next(refs))
    file = tmp_path / "report.json"
    runs = []

    def batch(_):
        runs.append(1)
        if len(runs) > 2:
            pytest.fail("Unexpected retry")
        if len(runs) == 2 and issue == "incomplete":
            raise ValueError("private diagnostic")
        return reconcile(*receipts(len(runs) == 2))

    monkeypatch.setattr(ordinary, "batch", batch)
    if issue == "early":
        assert ordinary.run(30, file) == 1
    else:
        with pytest.raises(ValueError):
            ordinary.run(30, file)
    data = json.loads(file.read_text())
    assert len(runs) == 2 and not data["ok"] and not data["complete"]
    assert data["total"]["unexpected"] == (0 if issue == "incomplete" else 3)
    assert "private" not in file.read_text()
