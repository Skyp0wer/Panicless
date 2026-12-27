"""Only closed aggregates can leave through an explicit, bound explanation request."""

import json
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from io import BytesIO
from pathlib import Path

import pytest

from panicless import __main__ as command
from panicless import advisor, diagnostics
from panicless.history import check_release
from panicless.workspace import Grant

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
ADMIN = Grant(role="owner", project="myshop", environment="staging")
LOCAL = advisor.Provider(mode="local", model="example", sections=["access"], calls_per_month=1)
API = advisor.Provider(
    mode="api",
    host="llm.example.invalid",
    port=443,
    credential="TEST",
    model="example",
    sections=["checks", "history"],
    calls_per_month=5,
    monthly_kopecks=100,
    reserve_kopecks=80,
)
TEXT = {"hypothesis": "Возможно, изменилась роль.", "task": "Сопоставить тесты по ролям."}
REPLY = {
    "choices": [
        {"message": {"role": "assistant", "content": json.dumps(TEXT)}, "finish_reason": "stop"}
    ]
}


def ingest(tmp, build):
    return check_release(
        project=SHOP / "project.json",
        package=ROOT / "packages/export-access/package.json",
        release=SHOP / build,
        state=tmp,
    )


@pytest.fixture
def lab(tmp_path, monkeypatch):
    ingest(tmp_path, "A")
    ingest(tmp_path, "B")

    class Client:
        data = json.dumps(REPLY).encode()
        status = 200
        calls = []

        def __init__(self, host, port, timeout):
            assert host in ("127.0.0.1", API.host) and timeout <= 10

        def request(self, method, path, *, body, headers):
            assert (method, path) == ("POST", "/v1/chat/completions")
            self.calls.append((json.loads(body), headers))

        def getresponse(self):
            if isinstance(Client.data, Exception):
                raise Client.data
            res = BytesIO(Client.data)
            res.headers = Message()
            res.headers.add_header("Content-type", "application/json")
            res.status = Client.status
            return res

        def close(self):
            pass

    monkeypatch.setattr(advisor, "HTTPConnection", Client)
    monkeypatch.setattr(advisor, "HTTPSConnection", Client)
    monkeypatch.setenv("PANICLESS_AI_TEST_KEY", "synthetic-credential")
    return Client


def test_template_cites_the_exact_profile_and_never_opens_a_transport(tmp_path, lab):
    web = advisor.explain(tmp_path, ADMIN, "web")
    onion = advisor.explain(tmp_path, ADMIN, "onion", API, consent="yes")
    assert web["facts"]["access"]["unexpected_allow"] == 1
    assert web["facts"]["access"]["incomplete"] == 0
    assert onion["facts"]["access"]["unexpected_allow"] == 0
    assert onion["facts"]["access"]["incomplete"] == 1
    assert onion["status"] == "private" and "approval" not in onion
    assert "привязку роли" in advisor.render(web)
    assert not lab.calls


@pytest.mark.parametrize("provider", [LOCAL, API])
def test_preview_payment_reservation_shared_cache_and_explicit_redaction(tmp_path, lab, provider):
    original = ingest(tmp_path, "B")
    preview = advisor.explain(tmp_path, ADMIN, "web", provider)
    receipt = preview["approval"]
    assert preview["status"] == "preview"
    assert advisor.explain(tmp_path, ADMIN, "web", provider, "no") == preview and not lab.calls

    def execute(_):
        return advisor.explain(tmp_path, ADMIN, "web", provider, receipt)

    with ThreadPoolExecutor(4) as pool:
        attempts = list(pool.map(execute, range(4)))
    assert sum(a["status"] == "ready" for a in attempts) == 1
    assert all(a["status"] in ("ready", "cached", "reserved") for a in attempts)
    assert execute(0)["status"] == "cached" and execute(1)["advice"] == TEXT
    ((body, headers),) = lab.calls
    assert body == preview["preview"]["request"]
    assert ("Authorization" in headers) == (provider.mode == "api")
    assert set(json.loads(body["messages"][1]["content"])) == set(provider.sections)
    for private in ("myshop", "onion", "staging", "release-184", "orders", "ci:run", "synthetic"):
        assert private not in json.dumps(body)
    assert b"synthetic-credential" not in (tmp_path / "panicless.sqlite3").read_bytes()
    assert ingest(tmp_path, "B") == original
    ingest(tmp_path, "C")
    changed = execute(2)
    assert changed["status"] == "preview"
    assert (
        advisor.explain(tmp_path, ADMIN, "web", provider, changed["approval"])["status"] == "limit"
    )
    assert len(lab.calls) == 1


@pytest.mark.parametrize(
    "raw",
    [
        b"not-json",
        b"[]",
        b"{}" * 17000,
        TimeoutError("private-example"),
        json.dumps(
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(TEXT | {"task": "<script>fail</script>"}),
                        },
                    }
                ]
            }
        ).encode(),
        json.dumps(
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(TEXT),
                            "tool_calls": ["private-example"],
                        },
                    }
                ]
            }
        ).encode(),
    ],
)
def test_failure_never_decides_status_or_triggers_automatic_retry(tmp_path, lab, raw):
    lab.data = raw
    receipt = advisor.explain(tmp_path, ADMIN, "web", LOCAL)["approval"]
    result = advisor.explain(tmp_path, ADMIN, "web", LOCAL, receipt)
    assert result["status"] == "unavailable" and result["source"] == "template"
    assert "private-example" not in json.dumps(result) + advisor.render(result)
    assert advisor.explain(tmp_path, ADMIN, "web", LOCAL, receipt)["status"] == "reserved"
    assert len(lab.calls) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"host": "http://example.invalid"},
        {"host": "localhost"},
        {"host": "127.0.0.1"},
        {"reserve_kopecks": 0},
        {"calls_per_month": 0},
        {"credential": "private-token"},
        {"mode": "local"},
        {"sections": ["raw"]},
    ],
)
def test_no_provider_can_request_unbounded_budget_or_raw_fields(changes):
    with pytest.raises(ValueError):
        advisor.Provider.model_validate(API.model_dump() | changes)


def test_diagnostics_preview_explicit_export_only_and_never_overwrite(
    tmp_path, lab, monkeypatch, capsys
):
    argv = [
        "panicless",
        "diagnostics",
        "--project",
        "myshop",
        "--environment",
        "staging",
        "--state",
        str(tmp_path),
    ]
    monkeypatch.setattr("sys.argv", argv)
    assert command.main() == 0
    response = json.loads(capsys.readouterr().out)
    path = tmp_path / "share.json"
    assert not path.exists()
    monkeypatch.setattr("sys.argv", argv + ["--out", str(path), "--consent", "old"])
    assert command.main() == 2 and not path.exists()
    monkeypatch.setattr("sys.argv", argv + ["--out", str(path), "--consent", response["approval"]])
    assert command.main() == 0 and json.loads(path.read_bytes()) == response["preview"]
    assert command.main() == 3 and not path.stat().st_mode & 0o077
    for private in ["onion", "orders", "staging", "myshop", "release", "ci:", "synthetic"]:
        assert private not in path.read_text().replace("release_count", "")
    with pytest.raises(PermissionError):
        diagnostics.preview(tmp_path, ADMIN.model_copy(update={"role": "developer"}))
    assert not lab.calls


def test_human_report_explains_preview_missing_data_and_fallback(tmp_path, lab):
    preview = advisor.explain(tmp_path, ADMIN, "web", LOCAL)
    assert "Запрос ещё не отправлен" in advisor.render(preview)
    assert "нет подтверждения" in advisor.render(preview)
    lab.status = 503
    result = advisor.explain(tmp_path, ADMIN, "web", LOCAL, preview["approval"])
    assert "Нет корректного ответа" in advisor.render(result)
    assert "Ранее зарезервированный" in advisor.render(
        advisor.explain(tmp_path, ADMIN, "web", LOCAL, preview["approval"])
    )
    assert len(lab.calls) == 1
