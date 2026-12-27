"""Reproducible sample reports and the extra, loopback-only WAF check."""

import json
from types import SimpleNamespace

import pytest

from examples import acceptance


def test_replay_and_two_phone_examples(tmp_path):
    steps = acceptance.examples(tmp_path)
    assert [row["revision"] for row in steps] == [1, 1, 1, 1, 1, 2]
    assert [row["violations"] for row in steps] == [0, 1, 1, 1, 0, 0]
    for project, staff in (("booking", "Оператор"), ("myshop", "Менеджер")):
        path = tmp_path / "files" / project / "B"
        assert staff in (path / "report.html").read_text()
        payload = json.loads((path / "report.json").read_bytes())
        assert payload["violations"] == payload["missing"] == 1
        assert payload["changes"][0]["ingress"] == "web"
        assert payload["changes"][1]["ingress"] == "onion"
        assert payload["waf"] == "insufficient_data"


@pytest.mark.parametrize(
    "bad", ["port", "counter", "origin", "log", "missing_marker", "wrong_marker", None]
)
def test_host_probe_is_bound_to_shop_port_and_needs_independent_evidence(bad, monkeypatch):
    counts = iter((4, 5 if bad == "counter" else 4))
    records = []

    class Loopback:
        def __init__(self, address, port, timeout):
            assert (address, port) == ("127.0.0.1", 18765) and timeout <= 5

        def request(self, method, path, headers):
            assert method == "GET" and path == "/api/control"
            key = headers["X-Panicless-Operation"]
            records.append(
                dict(id=key, decision="deny", status=403, policy="shop-control-v1", upstream="")
            )

        def getresponse(self):
            headers = {"X-Panicless-Proxy": "modsecurity-crs/4.32.0"}
            if bad != "missing_marker":
                headers["X-Panicless-Blocked-Operation"] = (
                    "unrelated" if bad == "wrong_marker" else records[0]["id"]
                )
            if bad == "origin":
                headers["X-Decision"] = "deny"
            return SimpleNamespace(status=403, headers=headers, read=lambda size: b"")

        def close(self):
            pass

    def compose(*args):
        if args[0] == "port":
            content = "0.0.0.0:18765" if bad == "port" else "127.0.0.1:18765"
        elif "shop" in args:
            content = str(next(counts))
        else:
            assert "waf" in args
            content = "" if bad == "log" else json.dumps(records[0])
        return SimpleNamespace(returncode=0, stdout=content)

    monkeypatch.setattr(acceptance, "compose", compose)
    monkeypatch.setattr(acceptance, "HTTPConnection", Loopback)
    if bad:
        with pytest.raises(ValueError):
            acceptance.host_check()
    else:
        row = acceptance.host_check()
        assert row["before"] == row["after"] == 4 and row["upstream"] == ""
    assert len(records) == (0 if bad == "port" else 1)
