"""Fixed MyShop workflow. Only opaque IDs, status codes and predicate results leave the lab."""

import csv
import json
import re
from contextlib import closing
from http.cookies import SimpleCookie
from io import StringIO
from uuid import uuid4

# Keys and HTTP expectations also define the independent host-side checklist.
CHECKS = {
    "guest.list": 401,
    "guest.order": 401,
    "catalog.prices": 200,
    "viewer.login": 200,
    "orders.initial": 200,
    "orders.zero": 422,
    "orders.over": 422,
    "orders.fraction": 422,
    "orders.retired": 404,
    "orders.unchanged": 200,
    "orders.one": 201,
    "orders.limit": 201,
    "orders.saved": 200,
    "orders.batch": 200,
    "viewer.logout": 200,
    "session.ended": 200,
    "guest.after": 401,
    "manager.login": 200,
    "manager.csv": 200,
    "manager.logout": 200,
}
SAMPLE_SIZE = 30
LARGE = 10
ORDER_FIELDS = ("id", "product_id", "quantity", "total")


def quantities(build):
    # A controlled change in the input mix. Only successfully observed orders are counted.
    large = 12 if build == "B" else 2
    return tuple(12 if index < large else 1 + index % 3 for index in range(SAMPLE_SIZE))


def valid_order(row, prices):
    return (
        isinstance(row, dict)
        and set(row) == set(ORDER_FIELDS)
        and all(type(value) is int for value in row.values())
        and row["id"] > 0
        and row["product_id"] in prices
        and 1 <= row["quantity"] <= 99
        and row["total"] == prices[row["product_id"]] * row["quantity"]
    )


def stored_once(rows, expected, prices):
    return (
        isinstance(rows, list)
        and all(valid_order(row, prices) for row in rows)
        and len(rows) == len(expected) == len({r["id"] for r in rows})
        and sorted(rows, key=lambda r: r["id"]) == sorted(expected, key=lambda r: r["id"])
    )


def valid_csv(body, expected):
    try:
        table = csv.reader(StringIO(body.decode("utf-8-sig")), strict=True)
        if tuple(next(table, ())) != ORDER_FIELDS:
            return False
        return sorted(table) == sorted([str(row[k]) for k in ORDER_FIELDS] for row in expected)
    except (UnicodeError, csv.Error):
        return False


class Cart:
    def __init__(self):
        self.cookie = None
        self.results = {}
        self.prices = {}
        self.expected = []

    def request(self, key, path, body=None):
        from check_shop import connection

        op = uuid4().hex
        headers = {"X-Panicless-Operation": op}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if body is not None:
            headers["Content-Type"] = "application/json"
        with closing(connection()) as client:
            client.request(
                "GET" if body is None else "POST",
                path,
                None if body is None else json.dumps(body),
                headers,
            )
            response = client.getresponse()
            content = response.read()
        if response.headers.get("X-Panicless-Proxy") != "modsecurity-crs/4.32.0":
            raise ValueError("Missing web proxy receipt")
        row = {"id": op, "status": response.status, "body_ok": False}
        self.results[key] = row
        if response.headers.get_content_type() == "application/json":
            try:
                content = json.loads(content)
            except (ValueError, UnicodeError):
                content = None
        return row, response.headers, content

    def login(self, role):
        row, headers, data = self.request(role + ".login", "/api/login", {"role": role})
        jar = SimpleCookie(headers.get("Set-Cookie", ""))
        token = jar.get("myshop_session")
        if token and re.fullmatch(r"[a-f0-9]{64}", token.coded_value):
            self.cookie = f"{token.key}={token.coded_value}"
            row["body_ok"] = data == {"role": role}

    def logout(self, role):
        row, headers, data = self.request(role + ".logout", "/api/logout", {})
        jar = SimpleCookie(headers.get("Set-Cookie", ""))
        token = jar.get("myshop_session")
        if token and token["max-age"] == "0":
            self.cookie = None
            row["body_ok"] = data == {"role": None}

    def expect_denial(self, key, body=None):
        row, _, data = self.request(key, "/api/orders", body)
        row["body_ok"] = isinstance(data, dict) and set(data) == {"detail"} and bool(data["detail"])

    def purchase(self, key, product, quantity, *, sample=False):
        wanted = {"product_id": product, "quantity": quantity}
        row, _, order = self.request(key, "/api/orders", wanted)
        confirmed = (
            valid_order(order, self.prices)
            and all(order[k] == value for k, value in wanted.items())
            and all(item["id"] != order["id"] for item in self.expected)
        )
        row["body_ok"] = confirmed
        if confirmed and row["status"] == 201:
            self.expected.append(order)
            if sample:
                row["large"] = order["quantity"] >= LARGE

    def verify_orders(self, key):
        row, _, data = self.request(key, "/api/orders")
        row["body_ok"] = stored_once(data, self.expected, self.prices)

    def verify_csv(self, build):
        row, headers, data = self.request("manager.csv", "/api/orders/export")
        evidence = headers.get("X-Evidence-ID")
        if evidence:
            row["evidence"] = evidence
            from check_shop import audit_entry

            matching = audit_entry(evidence)
            row["body_ok"] = (
                matching
                == dict(id=evidence, build=build, ingress="web", role="manager", decision="allow")
                and headers.get("X-Decision") == "allow"
                and headers.get_content_type() == "text/csv"
                and headers.get("Cache-Control") == "no-store"
                and isinstance(data, bytes)
                and valid_csv(data, self.expected)
            )

    def run(self, build):
        self.expect_denial("guest.list")
        self.expect_denial("guest.order", {"product_id": 1, "quantity": 1})
        row, _, items = self.request("catalog.prices", "/api/products")
        if not isinstance(items, list) or not all(
            isinstance(p, dict)
            and type(p.get("id")) is int
            and type(p.get("price")) is int
            and p["price"] > 0
            for p in items
        ):
            raise ValueError("Missing catalog")
        self.prices = {p["id"]: p["price"] for p in items}
        row["body_ok"] = len(self.prices) == len(items) and {1, 2} <= self.prices.keys()
        self.login("viewer")
        row, _, orders = self.request("orders.initial", "/api/orders")
        if not isinstance(orders, list) or not all(valid_order(o, self.prices) for o in orders):
            raise ValueError("Missing initial inventory")
        self.expected = list(orders)
        # One seed order plus two successful purchases from check_shop.collect.
        row["body_ok"] = len(orders) == 3 and stored_once(orders, self.expected, self.prices)
        for key, quantity in (("zero", 0), ("over", 100), ("fraction", 1.5)):
            self.expect_denial("orders." + key, {"product_id": 1, "quantity": quantity})
        self.expect_denial("orders.retired", {"product_id": max(self.prices) + 1, "quantity": 1})
        self.verify_orders("orders.unchanged")
        self.purchase("orders.one", 1, 1)
        self.purchase("orders.limit", 2, 99)
        self.verify_orders("orders.saved")
        for index, quantity in enumerate(quantities(build)):
            self.purchase(f"sample.{index}", 1, quantity, sample=True)
        self.verify_orders("orders.batch")
        self.logout("viewer")
        row, _, data = self.request("session.ended", "/api/me")
        row["body_ok"] = data == {"role": None}
        self.expect_denial("guest.after")
        self.login("manager")
        self.verify_csv(build)
        self.logout("manager")
        return self.results
