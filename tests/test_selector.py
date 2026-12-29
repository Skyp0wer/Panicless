"""The isolated owner client does not have to load a second copy of the server."""

import io
import socket
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from panicless.stack import bundle, compose, relay, selector
from panicless.stack.engine import Engine


def test_health_and_docker_use_the_same_isolated_client():
    script = Path(selector.__file__).read_bytes()
    image = bundle.relay()
    assert image["selector.py"] == script
    assert b"COPY selector.py /opt/panicless/selector.py" in image["Dockerfile"]
    assert compose.OWNER_CLIENT == ("python", "-I", "-S", "-B", "/opt/panicless/selector.py")
    called = []
    probe = SimpleNamespace(run=lambda *args, **kw: called.append((args, kw)))
    Engine._control(probe, "abcdef", "current")
    assert called == [(("exec", "abcdef", *compose.OWNER_CLIENT, "current"), {"timeout": 25})]
    assert relay.COMMAND == selector.COMMAND
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            "import runpy,sys; runpy.run_path(sys.argv[1]); "
            "assert not set(('asyncio','http.client','pydantic')) & sys.modules.keys()",
            str(selector.__file__),
        ],
        timeout=10,
    )
    assert result.returncode == 0


@pytest.mark.parametrize(
    "command, reply, expected",
    [
        ("current", b"a\n", "a"),
        ("current", b"b\n", "b"),
        ("current", b"empty\n", "empty"),
        ("current", b"ok\n", None),
        ("current", b"a", None),
        ("current", b"a\nextra", None),
        ("move a b 4.32.0", b"ok\n", "ok"),
        ("policy b a 4.32.0", b"busy\n", "busy"),
        ("move b a 4.32.0", b"busy\n", "busy"),
        ("rescue a b 4.32.0", b"busy\n", None),
        ("rescue a b 4.32.0", b"ok\n", "ok"),
        ("attach b 4.32.0", b"busy\n", None),
        ("probe b 4.32.0", b"error\n", None),
        ("timing", b"2 123456 0\n", "2 123456 0"),
        ("timing", b"2 x 1\n", None),
    ],
)
def test_control_replies_are_operation_specific(monkeypatch, command, reply, expected):
    sent = []
    client = SimpleNamespace(
        settimeout=sent.append,
        connect=sent.append,
        sendall=sent.append,
        makefile=lambda mode: io.BytesIO(reply),
    )
    monkeypatch.setattr(socket, "socket", lambda family: nullcontext(client))
    if expected is None:
        with pytest.raises(ValueError):
            selector.request(command.split())
    else:
        assert selector.request(command.split()) == expected
    assert sent == [20, selector.COMMAND, command.encode() + b"\n"]


@pytest.mark.parametrize("args", [[], ["bad"], ["current\n"], ["move", "a", "a"], ["probe", "c"]])
def test_command_is_checked_before_connecting(monkeypatch, args):
    monkeypatch.setattr(socket, "socket", lambda *_: pytest.fail("unexpected connection"))
    with pytest.raises(ValueError):
        selector.request(args)
