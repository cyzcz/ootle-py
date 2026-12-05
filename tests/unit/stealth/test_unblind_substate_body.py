"""Regression tests for ``unblind_output`` / ``parse_output_body`` on substate UTXOs."""

from __future__ import annotations

import json
from typing import Any

import pytest

from ootle._crypto._wasm_provider import WasmCryptoProvider
from ootle._crypto._wasm_stealth_helpers import parse_output_body
from ootle.errors import InvalidArgumentError


def test_unblind_output_accepts_persisted_engine_output_body_json(
    provider: WasmCryptoProvider,
    stealth_unblind_vector: dict[str, Any],
) -> None:
    """Indexer OutputBody JSON carries 'public_nonce' and no 'commitment' field."""
    vec = stealth_unblind_vector
    engine_body_json = json.dumps(
        {
            "public_nonce": vec["sender_public_nonce"],
            "encrypted_data": vec["encrypted_data"],
            "minimum_value_promise": 0,
            "viewable_balance": None,
        }
    )
    decrypted = provider.unblind_output(
        commitment=bytes.fromhex(vec["commitment"]),
        output_body_json=engine_body_json,
        view_secret=bytes.fromhex(vec["view_secret"]),
        skip_memo=False,
    )
    assert decrypted.value == vec["value"]
    assert decrypted.mask == bytes.fromhex(vec["mask"])


def test_unblind_output_accepts_nested_indexer_utxo_envelope_json(
    provider: WasmCryptoProvider,
    stealth_unblind_vector: dict[str, Any],
) -> None:
    """Indexer Utxo JSON nests Utxo.output.output around OutputBody."""
    vec = stealth_unblind_vector
    utxo_envelope_json = json.dumps(
        {
            "is_frozen": False,
            "output": {
                "output": {
                    "public_nonce": vec["sender_public_nonce"],
                    "encrypted_data": vec["encrypted_data"],
                    "minimum_value_promise": "0",
                    "viewable_balance": None,
                },
                "spend_condition": {"SignedBy": vec["sender_public_nonce"]},
                "tag": 0,
            },
        }
    )
    decrypted = provider.unblind_output(
        commitment=bytes.fromhex(vec["commitment"]),
        output_body_json=utxo_envelope_json,
        view_secret=bytes.fromhex(vec["view_secret"]),
        skip_memo=True,
    )
    assert decrypted.value == vec["value"]


@pytest.mark.parametrize(
    "bad_json",
    [
        "{not-valid-json",
        "[]",
        "{}",
        json.dumps({"public_nonce": "aa" * 16, "encrypted_data": "", "minimum_value_promise": 0}),
    ],
)
def test_parse_output_body_raises_invalid_argument_error_on_malformed_input(bad_json: str) -> None:
    """Malformed JSON or missing/invalid UTXO body fields raise InvalidArgumentError."""
    with pytest.raises(InvalidArgumentError):
        parse_output_body(bad_json)
