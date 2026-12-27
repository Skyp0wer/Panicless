"""Single-worker demo shop. All accounts, products and orders are local test data."""

import csv
import json
import os
import secrets
from io import StringIO
from pathlib import Path
from time import monotonic
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

BUILD = os.getenv("MYSHOP_BUILD", "C")
INGRESS = os.getenv("MYSHOP_INGRESS", "web")
if BUILD not in {"A", "B", "C"} or INGRESS not in {"web", "onion"}:
    raise RuntimeError("Unknown demo build or ingress")
if BUILD == "B" and os.getenv("MYSHOP_LAB") != "1":
    raise RuntimeError("Build B is restricted to the isolated demo lab")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
PRODUCTS = {
    1: {"id": 1, "name": "Бразилия Серрадо", "price": 790},
    2: {"id": 2, "name": "Эфиопия Иргачефф", "price": 990},
    3: {"id": 3, "name": "Колумбия Уила", "price": 890},
    4: {"id": 4, "name": "Кения Ньери", "price": 1090},
}
orders = [{"id": 1, "product_id": 1, "quantity": 1, "total": PRODUCTS[1]["price"]}]
AUDIT = Path("/tmp/myshop-audit.jsonl")
COOKIE = "myshop_session"
SESSION_TTL = 1800
Role = Literal["viewer", "manager"]
sessions: dict[str, tuple[Role, float]] = {}


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    role: Role


class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    product_id: int = Field(gt=0)
    quantity: int = Field(ge=1, le=99)


@app.get("/health")
async def health():
    return {"build": BUILD, "ingress": INGRESS}


@app.get("/api/control")
async def control(x_panicless_operation: Annotated[str, Header(pattern=r"^[a-f0-9]{32}$")]):
    # Count received canaries only. No account data or remote reset endpoint.
    with Path("/tmp/control-ids").open("a", encoding="ascii") as counter:
        print(x_panicless_operation, file=counter)
    return {"received": x_panicless_operation}


@app.post("/api/login")
async def login(data: Login, request: Request, response: Response):
    # The role picker is for the two synthetic accounts only.
    sessions.pop(request.cookies.get(COOKIE), None)
    now = monotonic()
    for key in [key for key, (_, deadline) in sessions.items() if deadline <= now]:
        del sessions[key]
    # Keep all 32 random bytes, with a restricted alphabet on the shared HTTP path.
    token = secrets.token_hex(32)
    sessions[token] = (data.role, now + SESSION_TTL)
    response.set_cookie(
        COOKIE, token, max_age=SESSION_TTL, path="/api", httponly=True, samesite="strict"
    )
    return {"role": data.role}


@app.post("/api/logout")
async def logout(request: Request, response: Response):
    sessions.pop(request.cookies.get(COOKIE), None)
    response.delete_cookie(COOKIE, path="/api")
    return {"role": None}


def session_role(request: Request) -> Role | None:
    session = sessions.get(request.cookies.get(COOKIE))
    return session[0] if session and session[1] > monotonic() else None


@app.get("/api/me")
async def me(request: Request):
    return {"role": session_role(request)}


async def require_role(request: Request) -> Role:
    role = session_role(request)
    if not role:
        raise HTTPException(401, "Войдите в демо-аккаунт")
    return role


SignedIn = Annotated[Role, Depends(require_role)]


@app.get("/api/products")
async def products():
    return list(PRODUCTS.values())


@app.get("/api/orders")
async def list_orders(_role: SignedIn):
    return orders


@app.post("/api/orders", status_code=201)
async def create_order(data: OrderCreate, _role: SignedIn):
    product = PRODUCTS.get(data.product_id)
    if not product:
        raise HTTPException(404, "Товар не найден")
    order = {
        "id": len(orders) + 1,
        "product_id": data.product_id,
        "quantity": data.quantity,
        "total": data.quantity * product["price"],
    }
    orders.append(order)
    return order


def can_export(role: Role) -> bool:
    # Only the isolated B/web fixture substitutes a decision for the viewer.
    if BUILD == "B" and INGRESS == "web" and role == "viewer":
        return True
    return role == "manager"


@app.get("/api/orders/export")
async def export_orders(role: SignedIn):
    decision = "allow" if can_export(role) else "deny"
    evidence_id = uuid4().hex
    record = {
        "id": evidence_id,
        "build": BUILD,
        "ingress": INGRESS,
        "role": role,
        "decision": decision,
    }
    with AUDIT.open("a", encoding="utf-8") as audit:
        audit.write(json.dumps(record) + "\n")
    headers = {"X-Decision": decision, "X-Evidence-ID": evidence_id, "Cache-Control": "no-store"}
    if os.environ.get("PANICLESS_APP_LOCAL") == "1":
        headers.update(
            {
                "X-Panicless-Action": "shop.export",
                "X-Panicless-Role": role,
                "X-Panicless-Decision": decision,
                "X-Panicless-Ref": evidence_id,
            }
        )
    if decision == "deny":
        raise HTTPException(403, "Выгрузка доступна только менеджеру", headers=headers)
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=["id", "product_id", "quantity", "total"])
    writer.writeheader()
    writer.writerows(orders)
    headers["Content-Disposition"] = 'attachment; filename="orders.csv"'
    return Response(output.getvalue(), media_type="text/csv", headers=headers)


app.mount("/", StaticFiles(directory=Path(__file__).with_name("public"), html=True), name="public")
