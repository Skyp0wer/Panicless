"""Synthetic room reservations. Only Docker-internal service names are needed."""

import json
import secrets
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from panicless_adapter import Traffic, decision_headers
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(docs_url=None, redoc_url=None)
COOKIE = "booking_session"
SESSIONS = {}
RESERVED = set()


def append(name: str, data: bytes):
    with (Path("/tmp") / name).open("ab") as out:
        out.write(data)


app.add_middleware(
    Traffic,
    routes={
        ("POST", "/session"): "login",
        ("GET", "/rooms"): "read",
        ("GET", "/reservations"): "list",
        ("POST", "/reservations"): "write",
        ("GET", "/reservations/export"): "export",
    },
    sink=lambda data: append("events.jsonl", data),
)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "operator"]


class Reservation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    room: int = Field(ge=1, le=3)
    slot: int = Field(ge=8, le=18)


def role(request: Request):
    role = SESSIONS.get(request.cookies.get(COOKIE))
    if not role:
        raise HTTPException(401)
    return role


@app.get("/health", include_in_schema=False)
def health():
    return {"ok": True}


@app.post("/session", operation_id="booking.login")
async def login(data: Login, response: Response, request: Request):
    # Role picker for demonstrator accounts only.
    SESSIONS.pop(request.cookies.get(COOKIE), None)
    if len(SESSIONS) >= 128:
        raise HTTPException(503)
    # Keep all 32 random bytes, with a restricted alphabet on the shared HTTP path.
    token = secrets.token_hex(32)
    SESSIONS[token] = data.role
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=900)
    return {"role": data.role}


@app.get("/rooms", operation_id="booking.rooms")
async def rooms():
    return {"rooms": [1, 2, 3]}


@app.get("/reservations", operation_id="booking.list")
async def reservations(request: Request):
    role(request)
    return sorted(RESERVED)


@app.post("/reservations", operation_id="booking.create", status_code=201)
async def reserve(data: Reservation, request: Request):
    role(request)
    key = data.room, data.slot
    if key in RESERVED:
        raise HTTPException(409)
    RESERVED.add(key)
    return data


@app.get("/reservations/export", operation_id="booking.export")
async def export(request: Request):
    subject = role(request)
    granted = subject == "operator"
    status = 200 if granted else 403
    decision = "allow" if granted else "deny"
    headers = decision_headers("booking.export", subject, decision, status)
    evidence = {
        "operation": "booking.export",
        "role": subject,
        "decision": decision,
        "ref": headers["X-Panicless-Ref"],
        "status": status,
    }
    append("decisions.jsonl", (json.dumps(evidence) + "\n").encode())
    headers["Cache-Control"] = "no-store"
    if not granted:
        raise HTTPException(status, "Private export", headers=headers)
    text = "room,slot\n" + "".join(f"{r},{t}\n" for r, t in sorted(RESERVED))
    return Response(text, media_type="text/csv", headers=headers)
