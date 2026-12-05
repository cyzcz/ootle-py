"""Regression coverage for faucet stealth claims and wallet stealth helpers."""

from __future__ import annotations

import pytest

from ootle import LocalSigner, OotleSecretKey, OotleWallet, TransactionBuilder
from ootle._async.stealth.faucet_path import apply_take_funds_stealth
from ootle._crypto._wasm_provider import WasmCryptoProvider
from ootle._types.address import ResourceAddress
from ootle._types.network import Network
from ootle._types.stealth import (
    EncryptedData,
    Output,
    StealthInput,
    StealthInputsStatement,
    StealthOutputsStatement,
    StealthTransferStatement,
)
from ootle.errors import CryptoBridgeError, InvalidArgumentError
from tests._helpers.stealth import REVEALED_RECEIVER

_RESOURCE_A = ResourceAddress("resource_" + ("01" * 32))
_RESOURCE_B = ResourceAddress("resource_" + ("09" * 32))
_COMMITMENT = b"\xaa" * 32


def _funded_faucet_builder() -> TransactionBuilder:
    tb = TransactionBuilder(Network.LOCAL_NET)
    tb.create_account(b"\x11" * 32).put_last_instruction_output_on_workspace("__acct_0")
    return tb


def test_faucet_stealth_guards_missing_revealed_fee_and_unverified_statement() -> None:
    provider = WasmCryptoProvider.load_default()
    wallet = OotleWallet(crypto=provider)
    dest = OotleSecretKey.random(Network.LOCAL_NET, crypto=provider).to_address(crypto=provider)
    stealth_only = wallet.generate_outputs_statement(
        [Output(destination=dest, amount=500, resource_address=_RESOURCE_A)],
        revealed=0,
    )
    with pytest.raises(InvalidArgumentError, match="revealed output"):
        apply_take_funds_stealth(
            _funded_faucet_builder(),
            set(),
            account_label="__acct_0",
            statement=stealth_only,
            pay_fees_from_revealed=True,
            bucket_label="__b0",
            fee_bucket_label="__f0",
        )

    unbalanced = StealthTransferStatement(
        inputs_statement=StealthInputsStatement.new_revealed_only(200),
        outputs_statement=StealthOutputsStatement.new_revealed_only(100, REVEALED_RECEIVER),
        balance_proof=None,
    )
    with pytest.raises(InvalidArgumentError, match="unbalanced"):
        apply_take_funds_stealth(
            _funded_faucet_builder(),
            set(),
            account_label="__acct_0",
            statement=unbalanced,
            pay_fees_from_revealed=False,
            bucket_label="__b1",
            fee_bucket_label="__f1",
        )

    unproven = StealthTransferStatement(
        inputs_statement=StealthInputsStatement(
            inputs=(StealthInput(commitment=_COMMITMENT),), revealed_amount=100
        ),
        outputs_statement=StealthOutputsStatement.new_revealed_only(100, REVEALED_RECEIVER),
        balance_proof=None,
    )
    with pytest.raises(InvalidArgumentError, match="balance_proof"):
        apply_take_funds_stealth(
            _funded_faucet_builder(),
            set(),
            account_label="__acct_0",
            statement=unproven,
            pay_fees_from_revealed=False,
            bucket_label="__b2",
            fee_bucket_label="__f2",
        )


def test_wallet_stealth_helpers_reject_bool_mixed_resources_bad_receiver_and_bad_decrypt() -> None:
    provider = WasmCryptoProvider.load_default()
    wallet = OotleWallet(
        LocalSigner(OotleSecretKey.random(Network.LOCAL_NET, crypto=provider)),
        crypto=provider,
    )

    with pytest.raises(TypeError, match="bool"):
        wallet.generate_outputs_statement([], revealed=True)

    dest = OotleSecretKey.random(Network.LOCAL_NET, crypto=provider).to_address(crypto=provider)
    out_a = Output(destination=dest, amount=100, resource_address=_RESOURCE_A)
    out_b = Output(destination=dest, amount=100, resource_address=_RESOURCE_B)
    with pytest.raises(InvalidArgumentError, match="resource_address"):
        wallet.generate_outputs_statement([out_a, out_b], revealed=0)

    with pytest.raises(CryptoBridgeError):
        wallet.generate_outputs_statement([], revealed=500, receiver=b"\xff" * 32)

    with pytest.raises(InvalidArgumentError, match="commitment"):
        wallet.decrypt_input_data(
            commitment=b"\xaa" * 16,
            encrypted_input=EncryptedData(raw=bytes(80)),
            sender_public_nonce=b"\x01" * 32,
            view_secret=b"\x02" * 32,
        )
    with pytest.raises(InvalidArgumentError, match="encrypted_input"):
        wallet.decrypt_input_data(
            commitment=_COMMITMENT,
            encrypted_input=EncryptedData.empty(),
            sender_public_nonce=b"\x01" * 32,
            view_secret=b"\x02" * 32,
        )
    with pytest.raises(InvalidArgumentError, match="sender_public_nonce"):
        wallet.decrypt_input_data(
            commitment=_COMMITMENT,
            encrypted_input=EncryptedData(raw=bytes(80)),
            sender_public_nonce=b"\x01" * 16,
            view_secret=b"\x02" * 32,
        )
    with pytest.raises(InvalidArgumentError, match="view_secret"):
        wallet.decrypt_input_data(
            commitment=_COMMITMENT,
            encrypted_input=EncryptedData(raw=bytes(80)),
            sender_public_nonce=b"\x01" * 32,
            view_secret=b"\x00" * 32,
        )
