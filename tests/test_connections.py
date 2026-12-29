"""A live client must remain reachable even if only its reader is waiting."""

import asyncio
import gc
import weakref
from types import SimpleNamespace

import pytest

from examples.myshop.live.onion import update
from panicless.stack import relay


@pytest.mark.parametrize("target", ["edge", "control", "onion", "service"])
@pytest.mark.parametrize("cancel", [True, False])
def test_keep_client_until_response_or_cancellation(monkeypatch, target, cancel):
    async def trial():
        pending = []
        ready = asyncio.Event()
        loop = asyncio.get_running_loop()
        warnings = []
        closed = []
        loop.set_exception_handler(lambda _, ctx: warnings.append(ctx["message"]))

        async def hold(*args):
            future = loop.create_future()
            pending.append(weakref.ref(future))
            ready.set()
            await future
            return "a"

        async def request(*args):
            return b"current\n"

        async def drain():
            pass

        reader = SimpleNamespace(read=request, readline=request)
        writer = SimpleNamespace(
            close=lambda: closed.append("closed"), write=lambda _: None, drain=drain
        )
        app = relay.Listener("a")
        if target == "edge":
            monkeypatch.setattr(relay, "tunnel", hold)
            call = app.accept(reader, writer)
        elif target == "control":
            monkeypatch.setattr(app, "command", hold)
            call = app.control(reader, writer)
        else:

            async def fail_after_hold(*_):
                await hold()
                raise ConnectionRefusedError()

            method = "open_connection" if target == "service" else "open_unix_connection"
            monkeypatch.setattr(asyncio, method, fail_after_hold)
            call = update.proxy(reader, writer, service=target == "service")
        task = weakref.ref(asyncio.create_task(call))
        del call
        await asyncio.wait_for(ready.wait(), 1)
        await asyncio.sleep(0)
        gc.collect()
        assert task() is not None and pending[0]() is not None
        client = task()
        if cancel:
            client.cancel()
            with pytest.raises(asyncio.CancelledError):
                await client
        else:
            pending[0]().set_result(None)
            if target in ("onion", "service"):
                with pytest.raises(ConnectionRefusedError):
                    await client
            else:
                await client
        assert closed == ["closed"]
        assert not app.clients and not app.busy
        del client
        await asyncio.sleep(0)
        gc.collect()
        assert not warnings and task() is None

    asyncio.run(trial())
