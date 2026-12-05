"""Unit regression tests for substate Amount, Address derivation, and receipt parsing."""

from __future__ import annotations

from typing import Any

import pytest

from ootle._types._json import parse_diff_summary, parse_receipt
from ootle._types._substate_json import parse_amount
from ootle._types.address import Address
from ootle._types.amount import Amount
from ootle._types.network import Network


@pytest.mark.parametrize("bad", [-1, -999, "-1", "-42", "1_000", " 42 ", "42\n", 1 << 128])
def test_parse_amount_rejects_negative_overflow_and_non_canonical_strings(bad: object) -> None:
    with pytest.raises(ValueError):
        parse_amount(bad)


def test_parse_amount_accepts_two_u64_le_digits_and_rejects_invalid_digits() -> None:
    assert parse_amount([42, 1]) == Amount(42 + (1 << 64))
    assert parse_amount(["+100"][0]) == Amount(100)
    with pytest.raises(ValueError):
        parse_amount([-1, 0])
    with pytest.raises(ValueError):
        parse_amount([0, 1 << 64])
    with pytest.raises(TypeError):
        parse_amount([True, 0])


def test_address_to_component_address_rejects_non_32_byte_owner_pk() -> None:
    bad_addr = Address(
        bech32m="otl_loc_bad",
        network=Network.LOCAL_NET,
        owner_pk=b"\x01" * 16,
        view_pk=b"\x02" * 32,
    )
    with pytest.raises(ValueError, match="32 bytes"):
        bad_addr.to_component_address()


def test_parse_receipt_decodes_engine_log_entries_and_rejects_negative_accounting() -> None:
    base_fee: dict[str, Any] = {
        "total_fee_payment": 1000,
        "total_fees_paid": 850,
        "total_fee_overcharge": 0,
        "cost_breakdown": {"breakdown": {"Initial": 500, "Storage": 350}},
    }
    receipt = parse_receipt(
        {
            "epoch": 7,
            "fee_receipt": base_fee,
            "logs": [
                {"message": "transfer executed", "level": "Info"},
                {"message": "bare log"},
                "legacy: ok",
            ],
        }
    )
    assert receipt.logs == ("info: transfer executed", "bare log", "legacy: ok")

    with pytest.raises(TypeError, match="expected a string"):
        parse_receipt({"epoch": 7, "fee_receipt": base_fee, "logs": [{"level": "Info"}]})

    with pytest.raises(ValueError):
        parse_receipt({"epoch": -1, "fee_receipt": base_fee})

    with pytest.raises(ValueError):
        parse_receipt(
            {
                "epoch": 1,
                "fee_receipt": {**base_fee, "total_fees_paid": -5},
            }
        )

    with pytest.raises(ValueError):
        parse_receipt(
            {
                "epoch": 1,
                "fee_receipt": {**base_fee, "cost_breakdown": {"breakdown": {"Storage": -1}}},
            }
        )

    with pytest.raises(ValueError):
        parse_diff_summary(
            {"upped": [{"substate_id": "component_a", "version": -1, "value_hash": "aa" * 32}]}
        )
    with pytest.raises(ValueError):
        parse_diff_summary({"downed": [{"substate_id": "utxo_a", "version": -1}]})
