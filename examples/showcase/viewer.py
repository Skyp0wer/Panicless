"""Read-only, scriptless viewer of selected synthetic HTML. No history or API mount."""

from pathlib import Path

import uvicorn
from site_files import PAGES
from starlette.applications import Starlette
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import Response
from starlette.routing import Route

from panicless.inputs import read_input

SITE = Path("/site")
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors "
    "'none'; base-uri 'none'; form-action 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


async def view(request):
    name = request.path_params.get("filename", "index.html")
    if name not in PAGES:
        return Response(status_code=404, headers=HEADERS)
    try:
        body = read_input(SITE / name, 2 * 1024 * 1024)
    except (OSError, ValueError):
        return Response(status_code=404, headers=HEADERS)
    if name != "index.html":
        link = '<p><a href="/">← Сводка защиты</a></p>'.encode()
        body = body.replace(b"<main>", b"<main>" + link, 1)
    return Response(body, media_type="text/html", headers=HEADERS)


if __name__ == "__main__":
    app = Starlette(routes=[Route("/", view), Route("/{filename}", view)])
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
        limit_concurrency=16,
    )
