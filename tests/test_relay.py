"""Admission is atomic at a connection boundary; only the application handles HTTP."""

import asyncio
import json
import socket
from threading import Event

import pytest

from panicless.stack import relay
from panicless.stream.model import ONION_SCOPE, SCOPE, State
from panicless.stream.monitor import Monitor


def test_only_the_selection_survives_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(relay, "RUN", tmp_path)
    assert relay.selection() is None
    relay.remember("b")
    assert relay.selection() == "b"
    assert [p.name for p in tmp_path.iterdir()] == ["active"]
    assert (tmp_path / "active").stat().st_mode & 0o777 == 0o600
    for bad in ("A", "a\n", "a b", "/tmp/b", ""):
        with pytest.raises(ValueError):
            relay.remember(bad)
        (tmp_path / "active").write_text(bad)
        with pytest.raises(ValueError):
            relay.selection()


@pytest.mark.parametrize("fail", ["probe", "handoff", "commit", "none"])
def test_hand_over_once_after_a_slow_purchase(monkeypatch, fail):
    started = Event()
    proceed = Event()
    calls = []

    def step(name):
        def run(*args, **kw):
            assert kw == ({"policy": False} if name == "handoff" else {})
            calls.append((name, *args))
            if name == "handoff":
                started.set()
                assert proceed.wait(3)
            if name == fail:
                raise OSError("Unavailable")

        return run

    monkeypatch.setattr(relay, "probe", step("probe"))
    monkeypatch.setattr(relay, "handoff", step("handoff"))
    monkeypatch.setattr(relay, "remember", step("commit"))

    async def trial():
        pending = asyncio.Event()
        seen = asyncio.Event()
        writes = []
        closed = []

        async def tunnel(first, reader, writer, path):
            writes.append((first, path))
            if first == b"pending":
                seen.set()
                await pending.wait()

        monkeypatch.setattr(relay, "tunnel", tunnel)
        listener = relay.Listener("a")

        class Peer:
            def __init__(self, value):
                self.value = value

            async def read(self, size):
                return self.value

            def close(self):
                closed.append(self.value)

        def send(value):
            peer = Peer(value)
            return asyncio.create_task(listener.accept(peer, peer))

        slow = send(b"pending")
        await seen.wait()
        change = asyncio.create_task(listener.command("move a b 4.32.0"))
        await send(b"another")
        assert listener.active == "a" and listener.busy == 1
        assert not started.is_set()
        pending.set()
        await slow
        if fail != "probe":
            assert await asyncio.to_thread(started.wait, 2)
            waiting = send(b"waiting")
            await asyncio.sleep(0)
            assert not listener.admit.is_set() and not waiting.done()
            with pytest.raises(ValueError):
                await listener.command("move a b 4.32.0")
            proceed.set()
        if fail == "none":
            assert await change == "ok" and listener.active == "b"
        else:
            with pytest.raises(OSError):
                await change
            assert listener.active == "a"
        if fail == "probe":
            waiting = send(b"waiting")
        await waiting
        assert listener.admit.is_set() and listener.clients == listener.busy == 0
        assert writes == [
            (b"pending", "/run/a/traffic.sock"),
            (b"another", "/run/a/traffic.sock"),
            (b"waiting", f"/run/{listener.active}/traffic.sock"),
        ]
        assert closed == [b"another", b"pending", b"waiting"]
        assert calls[0] == ("probe", "b", "4.32.0")
        assert len(calls) == {"probe": 1, "handoff": 2, "commit": 3, "none": 3}[fail]

    asyncio.run(trial())


@pytest.mark.parametrize(
    "bad",
    [
        "move a a 4.32.0",
        "move b a 4.32.0",
        "probe a",
        "move a b",
        "move a b 4.3",
        "move a b 4.32.0 extra",
        "move a c 4.32.0",
        "current 4.32.0",
        "move a a",
        "move b a",
        "move a c",
        "attach c",
        "probe unknown",
        "current ",
        "",
        "move a b a",
        "move a b\n",
        "probe /etc",
        "reload",
        "move A B",
    ],
)
def test_command_vocabulary_and_source_binding(bad):
    async def trial():
        app = relay.Listener("a")
        with pytest.raises(ValueError):
            await app.command(bad)
        assert app.active == "a" and app.admit.is_set()

    asyncio.run(trial())


def test_idle_timeout_keeps_a_live_connection_and_admission(monkeypatch):
    async def trial():
        app = relay.Listener("a")
        app.busy = 1
        app.idle.clear()
        monkeypatch.setattr(relay, "probe", lambda *_: None)
        monkeypatch.setattr(relay, "IDLE_TIMEOUT", 0.025)
        monkeypatch.setattr(relay, "SERVE_INTERVAL", 0.005)
        monkeypatch.setattr(relay, "DRAIN_INTERVAL", 0.015)
        with pytest.raises(relay.Busy):
            await app.command("move a b 4.32.0")
        assert app.busy == 1 and app.admit.is_set() and app.active == "a"
        assert app.moves == 0 and app.drains and app.longest_us > 0

    asyncio.run(trial())


@pytest.mark.parametrize("reason", [relay.Busy, TimeoutError, OSError, ValueError])
def test_control_only_distinguishes_the_idle_deadline(monkeypatch, reason):
    async def trial():
        app = relay.Listener("a")

        async def fail(lane):
            raise reason

        monkeypatch.setattr(app, "command", fail)
        a, b = socket.socketpair()
        with a, b:
            reader, writer = await asyncio.open_connection(sock=a)
            b.setblocking(False)
            loop = asyncio.get_running_loop()
            await loop.sock_sendall(b, b"move a b\n")
            await app.control(reader, writer)
            reply = await loop.sock_recv(b, 64)
            assert reply == (b"busy\n" if reason is relay.Busy else b"error\n")
            await writer.wait_closed()

    asyncio.run(trial())


def test_reattach_after_stop_never_replaces_a_live_selection(monkeypatch):
    monkeypatch.setattr(relay, "probe", lambda *_: None)
    monkeypatch.setattr(relay, "remember", lambda _: None)

    async def trial():
        app = relay.Listener("b")
        monkeypatch.setattr(relay, "detached", lambda _: False)
        with pytest.raises(ValueError):
            await app.command("attach a 4.32.0")
        assert app.active == "b" and app.admit.is_set()
        monkeypatch.setattr(relay, "detached", lambda _: True)
        assert await app.command("attach a 4.32.0") == "ok"
        assert app.active == "a" and app.admit.is_set()

    asyncio.run(trial())


@pytest.mark.parametrize("checks", [(False,), (True, False), (True, True)])
def test_rescue_keeps_the_selection_until_the_socket_is_confirmed_gone(monkeypatch, checks):
    seen = []
    decisions = iter(checks)

    def detached(lane):
        assert lane == "b"
        return next(decisions)

    def verify(lane, crs):
        assert lane == "a" and crs == "4.32.0"

    monkeypatch.setattr(relay, "detached", detached)
    monkeypatch.setattr(relay, "remember", seen.append)
    monkeypatch.setattr(relay, "probe", verify)
    monkeypatch.setattr(relay, "handoff", lambda *_a, **_kw: pytest.fail("lost worker"))

    async def trial():
        app = relay.Listener("b")
        if all(checks):
            assert await app.command("rescue b a 4.32.0") == "ok" and app.active == "a"
            assert seen == ["a"] and app.moves == 1
        else:
            with pytest.raises(ValueError):
                await app.command("rescue b a 4.32.0")
            assert not seen and app.active == "b" and app.moves == 0
        assert app.admit.is_set() and next(decisions, None) is None

    asyncio.run(trial())


def test_half_closed_request_still_receives_response_without_replay(monkeypatch):
    async def trial():
        opened = []
        incoming, outgoing = socket.socketpair()
        origin, backend = socket.socketpair()
        peer, peer_out = await asyncio.open_connection(sock=incoming)
        reader, writer = await asyncio.open_connection(sock=outgoing)
        origin_in, origin_out = await asyncio.open_connection(sock=origin)
        try:

            async def connect(path, **kw):
                opened.append(path)
                return await asyncio.open_connection(sock=backend)

            monkeypatch.setattr(relay.asyncio, "open_unix_connection", connect)
            task = asyncio.create_task(relay.Listener("a").accept(reader, writer))
            data = bytes(range(256)) * 600
            peer_out.write(data)
            peer_out.write_eof()
            assert await origin_in.read() == data
            origin_out.write(b"order accepted")
            origin_out.write_eof()
            assert await peer.read() == b"order accepted"
            await task
            assert opened == ["/run/a/traffic.sock"]
        finally:
            for stream in (peer_out, writer, origin_out):
                stream.close()
                await stream.wait_closed()

    asyncio.run(asyncio.wait_for(trial(), 5))


@pytest.mark.parametrize("scope", [SCOPE, ONION_SCOPE])
def test_replaced_datagram_queue_never_finishes_an_old_group(scope):
    monitor = Monitor(State(scope=scope), 10)
    event = b"<14>Jan  1 00:00:00 panicless: v2|catalog|200|1|0.001|"
    for i in range(1, 20):
        monitor.receive(event + str(i).encode(), 11)
    monitor.replace_source()
    monitor.replace_source()
    sample = monitor.snapshot(12)
    assert sample.delivery == "waiting" and not sample.sequenced and sample.total == 19
    assert sample.state.gaps == 1 and sample.state.discarded == 19
    monitor.receive(event + b"1", 13)
    sample = monitor.snapshot(14)
    assert sample.partial == 1 and not sample.state.groups and sample.state.gaps == 1


@pytest.mark.parametrize("ingress", ["web", "onion"])
def test_profile_lease_separates_releases_and_preserves_a_warm_queue(ingress):
    source, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    previous = b"edge." + ingress.encode() + b"." + b"f" * 64
    current = previous[:-1] + b"b"
    with source, receiver:
        receiver.setblocking(False)
        source.send(b"queued")
        relay.prepare_queue(receiver, None, previous, ingress)
        relay.prepare_queue(receiver, previous, previous, ingress)
        assert receiver.recv(32) == b"queued"
        source.send(b"old")
        source.send(b"old again")
        for bad in (current[:-1], current + b"a", current.upper(), b"", current + b"\n"):
            with pytest.raises(ValueError):
                relay.prepare_queue(receiver, previous, bad, ingress)
        with pytest.raises(ValueError):
            relay.prepare_queue(
                receiver, previous, current, "web" if ingress == "onion" else "onion"
            )
        assert receiver.recv(32) == b"old"
        relay.prepare_queue(receiver, previous, current, ingress)
        with pytest.raises(BlockingIOError):
            receiver.recv(32)
        source.send(b"new")
        relay.prepare_queue(receiver, current, current, ingress)
        assert receiver.recv(32) == b"new"
        source.send(b"future")
        relay.prepare_queue(receiver, current, previous, ingress)
        with pytest.raises(BlockingIOError):
            receiver.recv(32)


def test_overloaded_release_boundary_never_grants_an_unclean_profile():
    class Full:
        count = 0

        def recv(self, size):
            self.count += 1
            return b"!"

    queue = Full()
    with pytest.raises(ValueError, match="boundary"):
        relay.prepare_queue(queue, b"old", b"edge.web." + b"f" * 64, "web")
    assert queue.count == 1024


@pytest.mark.parametrize(
    "bad", [b"{}", b"null", b'{"sent":3,"v":2}', b'{"sent":true,"v":1}', b'{"sent":-1,"v":1}']
)
def test_invalid_sequence_never_activated(bad):
    with pytest.raises(ValueError):
        relay.new_policy(bad)


def test_shadow_counters_never_become_a_real_pause(monkeypatch):
    data = b'{"v":1,"sent":527,"myshop_orders":[1],"myshop_exports":[2],"pl_limits":[3]}'
    observed = []

    def exchange(client, path, *, body=None, limit):
        if body is None:
            return 200, {}, data
        observed.append(body)
        return 200, {}, b"ok"

    monkeypatch.setattr(relay, "exchange", exchange)
    monkeypatch.setattr(relay, "probe", lambda *_: None)
    monkeypatch.setattr(relay, "remember", lambda _: None)

    async def trial():
        app = relay.Listener("a")
        await app.command("policy a b 4.32.0")
        await app.command("move b a 4.32.0")

    asyncio.run(trial())
    assert json.loads(observed[0]) == dict(
        v=1, sent=527, myshop_orders=[], myshop_exports=[], pl_limits=[]
    )
    assert observed[1] == data


def test_continuous_short_calls_drain_under_a_brief_hold(monkeypatch):
    monkeypatch.setattr(relay, "SERVE_INTERVAL", 0.010)
    monkeypatch.setattr(relay, "DRAIN_INTERVAL", 1)
    monkeypatch.setattr(relay, "probe", lambda *_: None)
    monkeypatch.setattr(relay, "remember", lambda _: None)
    monkeypatch.setattr(relay, "handoff", lambda *a, **kw: None)

    async def trial():
        app = relay.Listener("a")
        assert await app.command("timing") == "0 0 0"
        app.busy = 1
        app.idle.clear()
        moving = asyncio.create_task(app.command("move a b 4.32.0"))
        while app.admit.is_set():
            await asyncio.sleep(0.001)
        assert not moving.done() and app.active == "a"
        app.busy = 0
        app.idle.set()
        await moving
        assert app.active == "b" and app.admit.is_set() and app.longest_us > 0
        assert await app.command("timing") == f"1 {app.longest_us} 1"

    asyncio.run(asyncio.wait_for(trial(), 3))


@pytest.mark.parametrize("outcome", ["moved", "transfer", "deferred", "cancelled"])
def test_staggered_readers_can_finish_but_new_connections_get_a_close_notice(monkeypatch, outcome):
    async def trial():
        waiting, release, short = asyncio.Event(), asyncio.Event(), asyncio.Event()
        seen = []
        app = relay.Listener("a")

        def move(*a, **kw):
            if outcome == "transfer":
                raise OSError("Unconfirmed state")

        async def route(first, reader, writer, path):
            seen.append((first, path))
            if first == b"original":
                waiting.set()
                await release.wait()
            if first == b"next" and path.endswith("/drain.sock"):
                short.set()

        class Visit:
            def __init__(self, value):
                self.value = value

            async def read(self, size):
                return self.value

            def close(self):
                pass

        async def visit(value):
            peer = Visit(value)
            await app.accept(peer, peer)

        monkeypatch.setattr(relay, "tunnel", route)
        monkeypatch.setattr(relay, "probe", lambda *_: None)
        monkeypatch.setattr(relay, "remember", lambda *_: None)
        monkeypatch.setattr(relay, "handoff", move)
        monkeypatch.setattr(relay, "IDLE_TIMEOUT", 0.30)
        monkeypatch.setattr(relay, "SERVE_INTERVAL", 0.010)
        monkeypatch.setattr(relay, "DRAIN_INTERVAL", 0.005)

        prior = asyncio.create_task(visit(b"original"))
        await waiting.wait()
        change = asyncio.create_task(app.command("move a b 4.32.0"))
        try:
            while not app.drains and not change.done():
                await asyncio.sleep(0.001)
            await visit(b"next")
            assert short.is_set() and not prior.done() and app.active == "a"
            if outcome == "deferred":
                with pytest.raises(relay.Busy):
                    await change
            elif outcome == "cancelled":
                change.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await change
            else:
                release.set()
                if outcome == "moved":
                    assert await change == "ok"
                else:
                    with pytest.raises(OSError):
                        await change
        finally:
            release.set()
            await prior
            await asyncio.gather(change, return_exceptions=True)
        target = "b" if outcome == "moved" else "a"
        await visit(b"final")
        assert app.admit.is_set() and app.active == target and app.clients == app.busy == 0
        assert seen == [
            (b"original", "/run/a/traffic.sock"),
            (b"next", "/run/a/drain.sock"),
            (b"final", f"/run/{target}/traffic.sock"),
        ]

    asyncio.run(asyncio.wait_for(trial(), 5))


@pytest.mark.parametrize("active", [None, "traffic", "drain"])
def test_recovery_must_check_both_shopper_sockets(monkeypatch, active):
    seen = []

    class Check:
        def settimeout(self, t):
            pass

        def close(self):
            pass

        def connect(self, path):
            seen.append(path)
            if path != f"/run/b/{active}.sock":
                raise ConnectionRefusedError()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

    monkeypatch.setattr(relay.socket, "socket", lambda *_: Check())
    assert relay.detached("b") == (active is None)
    if active != "traffic":
        assert set(seen) == {"/run/b/traffic.sock", "/run/b/drain.sock"}
