"""Regression coverage for ``AsyncWalletStealthAuthorizer`` and statement patching."""

from __future__ import annotations

import dataclasses
import json
from typing import TYPE_CHECKING, Any

import pytest

from ootle import LocalSigner, OotleSecretKey, OotleWallet, TransactionRequest
from ootle._async.stealth._authorizer_helpers import patch_stealth_statement
from ootle._async.stealth._authorizer_sign import create_stealth_authorizations
from ootle._async.stealth.authorizer import AsyncWalletStealthAuthorizer
from ootle._async.stealth.transfer import AsyncStealthTransfer
from ootle._crypto._wasm_provider import WasmCryptoProvider
from ootle._types.instructions import StealthTransferInstruction
from ootle._types.network import Network
from ootle._types.stealth import (
    SignatureRequirements,
    StealthSignerRequirement,
    StealthTransferStatement,
)
from ootle.errors import InvalidArgumentError
from tests._helpers.stealth import REVEALED_RECEIVER

from ._builder_helpers import COMMITMENT, COMPONENT, RESOURCE, make_client

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pytest_httpx import HTTPXMock


async def test_registered_authorizer_avoids_self_recursion_and_signs_stealth_input(
    httpx_mock: HTTPXMock,
) -> None:
    provider = WasmCryptoProvider.load_default()
    client = await make_client(httpx_mock, crypto=provider)
    spec0 = await (
        AsyncStealthTransfer(client, RESOURCE)
        .spend_revealed_input(COMPONENT, 100)
        .to_revealed_output(100)
        .prepare()
    )
    secret = OotleSecretKey.random(Network.LOCAL_NET, crypto=provider)
    wallet = OotleWallet(LocalSigner(secret), crypto=provider)
    _, public_nonce = provider.generate_keypair()
    req = StealthSignerRequirement(signer=wallet.default_address, public_nonce=public_nonce)
    hydrated = await AsyncWalletStealthAuthorizer.from_spec(wallet, spec0).prepare(client)
    spec = dataclasses.replace(
        hydrated,
        signature_requirements=SignatureRequirements.new_must_sign_with_account_key((req,)),
    )

    authorizer = AsyncWalletStealthAuthorizer.from_spec(wallet, spec)
    wallet.register(authorizer)

    auths = await authorizer.create_authorizations(client)
    assert len(auths) == 1
    sealed = wallet.seal(
        TransactionRequest(transaction=spec.unsigned).with_authorizations(auths),
        crypto=provider,
    )
    assert sealed.json
    await client.aclose()


async def test_create_authorizations_before_prepare_with_stealth_inputs_raises(
    httpx_mock: HTTPXMock,
) -> None:
    provider = WasmCryptoProvider.load_default()
    client = await make_client(httpx_mock, crypto=provider)
    secret = OotleSecretKey.random(Network.LOCAL_NET, crypto=provider)
    wallet = OotleWallet(LocalSigner(secret), crypto=provider)
    spec = await (
        AsyncStealthTransfer(client, RESOURCE)
        .spend_stealth_input(wallet.default_address, COMMITMENT)
        .to_revealed_output(100)
        .prepare()
    )
    authorizer = AsyncWalletStealthAuthorizer.from_spec(
        wallet, spec, view_secret=secret.view_secret
    )
    with pytest.raises(InvalidArgumentError, match="prepare"):
        await authorizer.create_authorizations(client)
    await client.aclose()


async def test_create_authorizations_commits_to_default_signer_under_non_seal_main_signer(
    httpx_mock: HTTPXMock,
) -> None:
    provider = WasmCryptoProvider.load_default()
    client = await make_client(httpx_mock, crypto=provider)
    spec0 = await (
        AsyncStealthTransfer(client, RESOURCE)
        .spend_revealed_input(COMPONENT, 100)
        .to_revealed_output(100)
        .prepare()
    )
    secret = OotleSecretKey.random(Network.LOCAL_NET, crypto=provider)
    signer = LocalSigner(secret)
    wallet = OotleWallet(signer, crypto=provider)
    _, public_nonce = provider.generate_keypair()
    req = StealthSignerRequirement(signer=wallet.default_address, public_nonce=public_nonce)
    hydrated = await AsyncWalletStealthAuthorizer.from_spec(wallet, spec0).prepare(client)
    unsigned_none = dataclasses.replace(
        hydrated.unsigned,
        json=json.dumps({**json.loads(hydrated.unsigned.json), "main_signer": "None"}),
    )
    spec = dataclasses.replace(
        hydrated,
        unsigned=unsigned_none,
        signature_requirements=SignatureRequirements.new_must_sign_with_account_key((req,)),
    )

    recorded_authorizers: list[tuple[bytes, ...]] = []

    class _RecordingSpendCrypto:
        def stealth_dh_secret(
            self,
            network_byte: int,
            owner_secret: bytes,
            view_secret: bytes,
            public_nonce: bytes,
        ) -> bytes:
            return provider.stealth_dh_secret(network_byte, owner_secret, view_secret, public_nonce)

        def public_key_from_secret(self, sk: bytes) -> bytes:
            return provider.public_key_from_secret(sk)

        def add_transaction_signer(
            self, tx_json: str, signer_sk: bytes, seal_pk: bytes, authorizers: Sequence[bytes]
        ) -> str:
            seq = tuple(authorizers)
            recorded_authorizers.append(seq)
            return provider.add_transaction_signer(tx_json, signer_sk, seal_pk, seq)

    auths = await create_stealth_authorizations(wallet, spec, _RecordingSpendCrypto())
    assert len(auths) == 1
    one_time_pk = signer.stealth_public_key(public_nonce, crypto=provider)
    expected_keys = tuple(sorted({one_time_pk, wallet.default_address.owner_pk}))
    assert recorded_authorizers == [expected_keys]
    await client.aclose()


def test_patch_stealth_statement_patches_fee_block_and_rejects_duplicates() -> None:
    old_stmt = StealthTransferStatement.revealed_only(10, 10, REVEALED_RECEIVER)
    new_stmt = StealthTransferStatement.revealed_only(25, 25, REVEALED_RECEIVER)
    ins_json = StealthTransferInstruction(resource=RESOURCE, statement=old_stmt).to_json()

    fee_only_tx = json.dumps({"fee_instructions": [ins_json], "instructions": []})
    patched: dict[str, Any] = json.loads(patch_stealth_statement(fee_only_tx, new_stmt))
    assert (
        patched["fee_instructions"][0]["StealthTransfer"]["statement"]["inputs_statement"][
            "revealed_amount"
        ]
        == 25
    )

    dup_tx = json.dumps({"fee_instructions": [ins_json], "instructions": [ins_json]})
    with pytest.raises(InvalidArgumentError, match="multiple StealthTransfer"):
        patch_stealth_statement(dup_tx, new_stmt)
