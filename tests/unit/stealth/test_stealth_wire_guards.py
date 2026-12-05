"""Regression tests for stealth wire round-trips, bool rejections, and integer bounds."""

from __future__ import annotations

from typing import Any

import pytest

from ootle._types.stealth import (
    DecryptedData,
    ElgamalVerifiableBalance,
    EncryptedData,
    OneTimePublicKey,
    RevealedOutput,
    StealthInput,
    StealthInputsStatement,
    StealthOutputBody,
    StealthOutputsStatement,
    StealthTransferStatement,
    StealthUnspentOutput,
    UnspentOutput,
    ViewableBalanceProof,
)


def _valid_unspent_output() -> UnspentOutput:
    return UnspentOutput(
        commitment=b"\xaa" * 32,
        sender_public_nonce=b"\xbb" * 32,
        encrypted_data=EncryptedData(raw=bytes(80)),
        minimum_value_promise=0,
    )


def test_stealth_input_preserves_script_path_witness_round_trip() -> None:
    """ScriptPath witnesses must survive StealthInputsStatement JSON round-trips."""
    script_witness: dict[str, Any] = {
        "ScriptPath": {
            "condition": [{"Builtin": {"AfterEpoch": 100}}],
            "proof": {"siblings": ["11" * 32]},
            "data": "deadbeef",
        }
    }
    raw_stmt = {
        "inputs": [{"commitment": "22" * 32, "witness": script_witness}],
        "revealed_amount": 0,
    }
    parsed = StealthInputsStatement.from_json(raw_stmt)
    assert parsed.to_json() == raw_stmt


def test_stealth_input_from_json_requires_witness_field() -> None:
    """Missing 'witness' in StealthInput wire JSON must be rejected per upstream spec."""
    with pytest.raises(KeyError, match="witness"):
        StealthInput.from_json({"commitment": "22" * 32})


def test_stealth_transfer_statement_preserves_covenant_claims_round_trip() -> None:
    """Non-empty TIP-0006 covenant_claims must not be dropped during JSON round-trips."""
    claim: dict[str, Any] = {
        "partition_input_index": 0,
        "revealed_amount": "50",
        "signature": {"public_nonce": "33" * 32, "signature": "44" * 32},
    }
    payload: dict[str, Any] = {
        "inputs_statement": {
            "inputs": [{"commitment": "11" * 32, "witness": "KeyPath"}],
            "revealed_amount": 0,
        },
        "outputs_statement": {
            "outputs": [],
            "revealed_output": None,
            "agg_range_proof": "",
        },
        "balance_proof": {"public_nonce": "55" * 32, "signature": "66" * 32},
        "covenant_claims": [claim],
    }
    parsed = StealthTransferStatement.from_json(payload)
    assert parsed.to_json()["covenant_claims"] == [claim]


def test_stealth_statements_reject_non_dict_list_elements() -> None:
    with pytest.raises(TypeError, match="object"):
        StealthInputsStatement.from_json({"inputs": ["bad"], "revealed_amount": 0})
    with pytest.raises(TypeError, match="object"):
        StealthOutputsStatement.from_json(
            {"outputs": [123], "revealed_output": None, "agg_range_proof": ""}
        )


def test_viewable_balance_proof_and_elgamal_enforce_32_byte_fields() -> None:
    fields: dict[str, bytes] = dict.fromkeys(
        (
            "elgamal_encrypted",
            "elgamal_public_nonce",
            "c_prime",
            "e_prime",
            "r_prime",
            "s_v",
            "s_m",
            "s_r",
        ),
        b"\x01" * 32,
    )
    bad = dict(fields, c_prime=b"\x01" * 31)
    with pytest.raises(ValueError, match="32 bytes"):
        ViewableBalanceProof(**bad)
    with pytest.raises(ValueError, match="32 bytes"):
        ElgamalVerifiableBalance(encrypted=b"\x01" * 31, public_nonce=b"\x02" * 32)


def test_stealth_carriers_reject_bool_and_integer_overflow() -> None:
    out = _valid_unspent_output()
    with pytest.raises(TypeError, match="bool"):
        RevealedOutput(amount=True, receiver=b"\x01" * 32)
    with pytest.raises(ValueError, match="u128"):
        RevealedOutput(amount=1 << 128, receiver=b"\x01" * 32)
    with pytest.raises(TypeError, match="bool"):
        StealthInputsStatement(inputs=(), revealed_amount=True)
    with pytest.raises(TypeError, match="bool"):
        StealthUnspentOutput(output=out, auth={"Key": "ff" * 32}, tag=True)
    with pytest.raises(TypeError, match="bool"):
        DecryptedData(mask=b"\x01" * 32, value=True)
    with pytest.raises(ValueError, match="u64"):
        DecryptedData(mask=b"\x01" * 32, value=1 << 64)
    with pytest.raises(ValueError, match="non-negative"):
        StealthOutputBody(
            public_nonce=b"\xaa" * 32,
            encrypted_data=EncryptedData.empty(),
            minimum_value_promise=-1,
        )


def test_stealth_hex_decoders_reject_0x_prefix_and_whitespace() -> None:
    with pytest.raises(ValueError, match="0x"):
        EncryptedData.from_json("0x" + "00" * 80)
    with pytest.raises(ValueError, match="0x"):
        OneTimePublicKey.from_json("0x" + "11" * 32)
    with pytest.raises(ValueError, match="whitespace"):
        OneTimePublicKey.from_json("  " + "11" * 32)
    with pytest.raises(ValueError, match="whitespace"):
        OneTimePublicKey.from_json(" " + "11" * 32)
