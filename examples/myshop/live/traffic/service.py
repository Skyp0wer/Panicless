"""One private datagram listener and a read-only loopback-published dashboard."""

import asyncio
import os
import socket
import sys
import time
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from panicless.inputs import unique_json
from panicless.stream import partial
from panicless.stream.checkpoint import owner, restore, save
from panicless.stream.clock import ObserverClock
from panicless.stream.connections import tracked
from panicless.stream.datagrams import DatagramReader
from panicless.stream.model import Decision, scope_for
from panicless.stream.monitor import Monitor
from panicless.stream.receiver import channel
from panicless.stream.report import dashboard
from panicless.stream.wire import IDLE_POLL

EDGE = os.environ.get("PANICLESS_SCOPE")
PROFILE = EDGE or scope_for(os.environ.get("MYSHOP_INGRESS", "web"))
DIRECTORY = Path("/state")
CONTROL = DIRECTORY / "review.sock"
SOCKET = Path("/run/panicless/events.sock")
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors "
    "'none'; base-uri 'none'; form-action 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


async def flush(monitor, path):
    if not monitor.dirty:
        return
    monitor.dirty = False
    try:
        # Capture on the event loop, fsync outside the datagram reader.
        data = monitor.checkpoint()
        await asyncio.to_thread(save, path, data)
        monitor.storage_ok = True
    except (OSError, ValueError):
        monitor.dirty = True
        monitor.storage_ok = False


@asynccontextmanager
async def lifespan(app):
    with owner(DIRECTORY) as path, ExitStack() as stack:
        try:
            state = restore(path, PROFILE)
            original = partial.checkpoint(state)
            monitor = Monitor.for_datagrams(state, time.time())
            now = ObserverClock(monitor)
            if EDGE or monitor.dirty:
                save(path, state.model_dump_json().encode())
                monitor.dirty = False
        except (ValueError, OSError):
            # Neither silently reset nor overwrite an unreadable checkpoint.
            app.state.monitor = None
            yield
            return
        app.state.monitor = monitor
        app.state.clock = now
        shared = bool(EDGE and os.getenv("PANICLESS_SHARED_FEED") == "1")
        receiver, lease = stack.enter_context(channel(SOCKET, scope=PROFILE if shared else None))
        datagrams = DatagramReader(receiver, lease.pending if shared else None)
        if lease:
            monitor.tail = partial.read(lease.take_tail(), original)

        def collect():
            datagrams.collect(monitor, now)

        def replay():
            # Drain the bounded transfer before accepting service or shutting
            # down. Live datagrams have a later serial and remain on the socket.
            while datagrams.pending:
                collect()

        replay()

        # Only the owner volume contains this socket. It is not mounted into
        # NGINX, and there is no HTTP or datagram command interface.
        lock = asyncio.Lock()
        done = asyncio.Event()

        @tracked
        async def review(reader, writer):
            try:
                request = await asyncio.wait_for(reader.readline(), timeout=2)
                decision = Decision.model_validate(unique_json(request))
                async with lock:
                    if done.is_set():
                        raise ValueError("Closing")
                    changed = monitor.state.review(decision, int(now()))
                    monitor.dirty |= changed
                    await flush(monitor, path)
                    if not monitor.storage_ok:
                        raise ValueError("Unsaved feedback")
                writer.write(b"ok\n")
            except (ValueError, OSError):
                writer.write(b"error\n")
            finally:
                writer.close()

        control = await asyncio.start_unix_server(review, str(CONTROL), limit=512, backlog=4)
        CONTROL.chmod(0o600)

        def reconnect():
            # A relay restart creates a different queue. Never let a healthy
            # dashboard continue reading an orphaned descriptor.
            nonlocal receiver, lease, datagrams
            if lease is None:
                return
            try:
                if lease.current(SOCKET):
                    return
                pending = ExitStack()
                with pending:
                    new, fresh = pending.enter_context(channel(SOCKET, scope=PROFILE))
                    reader = DatagramReader(new, fresh.pending)
                    loop.add_reader(new, collect)
                    loop.remove_reader(receiver)
                    stack.close()
                    stack.enter_context(pending.pop_all())
                    receiver, lease, datagrams = new, fresh, reader
                    monitor.replace_source()
                    replay()
            except (OSError, ValueError):
                # Retain the old reader until a verified replacement is ready.
                # A stale signal is still reported by the normal delivery clock.
                return

        async def upkeep():
            while not done.is_set():
                reconnect()
                datagrams.align_if_empty()
                monitor.tick(now())
                async with lock:
                    await flush(monitor, path)
                await asyncio.sleep(IDLE_POLL)

        loop = asyncio.get_running_loop()
        loop.add_reader(receiver, collect)
        task = asyncio.create_task(upkeep())
        try:
            yield
        finally:
            loop.remove_reader(receiver)
            done.set()
            control.close()
            await control.wait_closed()
            CONTROL.unlink(missing_ok=True)
            await task
            if lease:
                await datagrams.finish_group(monitor, now)
                monitor.tick(now())
                tail = partial.seal(monitor)
            else:
                collect()
                monitor.close()
            await flush(monitor, path)
            if lease and monitor.storage_ok:
                lease.finish(tail)


async def read(request):
    monitor = request.app.state.monitor
    if monitor is None:
        return Response(
            "Профиль недоступен. Проверьте локальное хранилище.",
            status_code=503,
            media_type="text/plain",
            headers=HEADERS,
        )
    if request.url.path == "/health":
        # Container readiness is independent of the upstream producer.
        ok = monitor.storage_ok
        return Response(
            "ok" if ok else "storage",
            status_code=200 if ok else 503,
            media_type="text/plain",
            headers=HEADERS,
        )
    snapshot = monitor.snapshot(request.app.state.clock())
    if request.url.path == "/snapshot.json":
        return Response(
            snapshot.model_dump_json(),
            media_type="application/json",
            headers={**HEADERS, "X-Panicless-Pulses": str(monitor.pulses)},
        )
    paused = request.query_params.get("pause") == "1"
    headers = HEADERS if paused else {**HEADERS, "Refresh": "3"}
    return HTMLResponse(
        dashboard(
            snapshot,
            live=True,
            paused=paused,
            project=os.environ.get("PANICLESS_PROJECT", "MyShop"),
            generic=os.environ.get("PANICLESS_APPLICATION") == "custom",
            build=os.environ.get("PANICLESS_BUILD", "C"),
        ),
        headers=headers,
    )


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--review":
        try:
            decision = Decision(scope=PROFILE, index=int(sys.argv[2]), reason=sys.argv[3])
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(4)
                client.connect(str(CONTROL))
                client.sendall(decision.model_dump_json().encode() + b"\n")
                if client.makefile("rb").readline(16) != b"ok\n":
                    raise ValueError("Unconfirmed")
        except (ValueError, OSError):
            print(
                "Отметка не подтверждена. Сверьте номер группы и состояние профиля.",
                file=sys.stderr,
            )
            raise SystemExit(2) from None
        print("Отметка сохранена. Эталон и правила доступа сохранены без изменений.")
        return
    if sys.argv[1:] == ["--restore-initial"]:
        with owner(DIRECTORY) as path:
            state = restore(path, PROFILE)
            state.rollback()
            save(path, state.model_dump_json().encode())
        return
    if sys.argv[1:]:
        raise SystemExit(2)
    app = Starlette(
        routes=[Route(url, read) for url in ("/", "/health", "/snapshot.json")],
        lifespan=lifespan,
    )
    app.router.redirect_slashes = False
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8090,
        proxy_headers=False,
        access_log=False,
        server_header=False,
        log_level="error",
        ws="none",
        limit_concurrency=24,
    )


if __name__ == "__main__":
    main()
