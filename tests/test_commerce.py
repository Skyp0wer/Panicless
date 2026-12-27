"""Financial arithmetic, inventory consistency and complete CSV reconciliation."""

import pytest

from examples.myshop.live.defense.commerce import (
    LARGE,
    SAMPLE_SIZE,
    Cart,
    quantities,
    stored_once,
    valid_csv,
    valid_order,
)

PRICES = {1: 790, 2: 990}
SMALL = {"id": 1, "product_id": 1, "quantity": 1, "total": 790}
BIG = {"id": 2, "product_id": 2, "quantity": 99, "total": 98010}


def test_amounts_are_confirmed_against_catalog_and_exact_saved_rows():
    assert stored_once([SMALL, BIG], [BIG, SMALL], PRICES)
    for wrong in (
        {"id": 0},
        {"id": True},
        {"quantity": 0},
        {"quantity": 100},
        {"total": True},
        {"quantity": 1.0},
        {"product_id": 3},
        {"total": 791},
        {"total": 0},
        {"extra": 2},
    ):
        assert not valid_order(SMALL | wrong, PRICES)
    assert not stored_once([SMALL, SMALL], [SMALL, SMALL], PRICES)
    assert not stored_once([SMALL], [SMALL, BIG], PRICES)
    assert not stored_once([SMALL, BIG], [SMALL], PRICES)


@pytest.mark.parametrize(
    "body",
    [
        b"id,product_id,quantity,total\n2,2,99,98010\n1,1,1,790\n",
        b"\xef\xbb\xbfid,product_id,quantity,total\r\n1,1,1,790\r\n2,2,99,98010\r\n",
    ],
)
def test_export_requires_all_rows_and_columns_exactly_once(body):
    assert valid_csv(body, [SMALL, BIG])
    for damaged in (
        b"",
        b"\x80",
        body.replace(b"id,", b"wrong,", 1),
        body.replace(b"98010", b"98011"),
        body + b"1,1,1,790\n",
        body.replace(b"2,2,99,98010", b"1,1,1,790"),
        body.replace(b"1,1,1,790", b""),
    ):
        assert not valid_csv(damaged, [SMALL, BIG])


def test_test_input_mix_is_independent_from_criteria():
    for k, n in (("A", 2), ("B", 12), ("C", 2)):
        values = quantities(k)
        assert len(values) == SAMPLE_SIZE == 30
        assert all(1 <= n <= 99 for n in values)
        assert sum(q >= LARGE for q in values) == n
    assert quantities("C") == quantities("A")


@pytest.mark.parametrize("wrong", [{"id": 1}, {"quantity": 2}, {"total": 100}, {"total": 98011}])
def test_correct_status_cannot_turn_a_bad_order_into_a_sample(monkeypatch, wrong):
    cart = Cart()
    cart.prices = PRICES
    cart.expected = [SMALL]
    reading = {"status": 201}
    monkeypatch.setattr(cart, "request", lambda *args: (reading, {}, BIG | wrong))
    cart.purchase("sample.0", 2, 99, sample=True)
    assert cart.expected == [SMALL] and not reading["body_ok"] and "large" not in reading
