"""One private datagram listener and a read-only loopback-published dashboard."""

import asyncio
import os
import socket
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from panicless.inputs import unique_json
from panicless.stream.checkpoint import owner, restore, save
from panicless.stream.model import Decision, scope_for
from panicless.stream.monitor import Monitor
from panicless.stream.report import dashboard

# Keep rate and gap measurements independent of adjustments to the wall clock.
EPOCH = time.time() - time.monotonic()


def now() -> float:
    return EPOCH + time.monotonic()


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
        data = monitor.state.model_dump_json().encode()
        await asyncio.to_thread(save, path, data)
        monitor.storage_ok = True
    except (OSError, ValueError):
        monitor.dirty = True
        monitor.storage_ok = False


@asynccontextmanager
async def lifespan(app):
    with owner(DIRECTORY) as path, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        try:
            state = restore(path, PROFILE)
            monitor = Monitor.for_datagrams(state, now())
            if EDGE or monitor.dirty:
                save(path, state.model_dump_json().encode())
                monitor.dirty = False
        except (ValueError, OSError):
            # Neither silently reset nor overwrite an unreadable checkpoint.
            app.state.monitor = None
            yield
            return
        app.state.monitor = monitor
        if SOCKET.is_socket():
            SOCKET.unlink()
        receiver.setblocking(False)
        receiver.bind(str(SOCKET))
        SOCKET.chmod(0o660)

        def collect():
            for _ in range(64):
                try:
                    frame = receiver.recv(256)
                except BlockingIOError:
                    break
                monitor.receive(frame, now())

        # Only the owner volume contains this socket. It is not mounted into
        # NGINX, and there is no HTTP or datagram command interface.
        lock = asyncio.Lock()
        done = asyncio.Event()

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

        async def upkeep():
            while not done.is_set():
                monitor.tick(now())
                async with lock:
                    await flush(monitor, path)
                await asyncio.sleep(0.25)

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
            collect()
            monitor.close()
            await flush(monitor, path)
            SOCKET.unlink(missing_ok=True)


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
    snapshot = monitor.snapshot(now())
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
