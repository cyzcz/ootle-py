"""Validation regression tests for account, component, faucet, and fee builders."""

from __future__ import annotations

import pytest
from pytest_httpx import HTTPXMock

from ootle import AsyncOotleClient, LocalSigner, OotleSecretKey, OotleWallet, TransactionBuilder
from ootle._types.address import ResourceAddress
from ootle._types.network import Network
from ootle._types.template import TemplateBlob
from ootle.errors import InvalidArgumentError

from ._helpers import mock_network

_RESOURCE = ResourceAddress("resource_" + ("03" * 32))


def _wallet() -> OotleWallet:
    return OotleWallet(LocalSigner(OotleSecretKey.random(Network.LOCAL_NET)))


@pytest.mark.parametrize("bad_fee", [0, -1, -500, True, False])
def test_transaction_builder_pay_fee_rejects_non_positive_and_bool(bad_fee: int) -> None:
    tb = TransactionBuilder(Network.LOCAL_NET)
    with pytest.raises(InvalidArgumentError):
        tb.pay_fee_from_component("component_x", bad_fee)
    tb_ws = (
        TransactionBuilder(Network.LOCAL_NET)
        .call_method("component_x", "take")
        .put_last_instruction_output_on_workspace("ws_acct")
    )
    with pytest.raises(InvalidArgumentError):
        tb_ws.pay_fee_from_workspace_component("ws_acct", bad_fee)


@pytest.mark.parametrize("bad_fee", [0, -1, -500, True, False])
async def test_pay_fee_rejects_non_positive_and_bool_without_mutating_wants(
    httpx_mock: HTTPXMock,
    bad_fee: int,
) -> None:
    mock_network(httpx_mock)
    async with AsyncOotleClient.connect("http://idx", wallet=_wallet()) as client:
        acct = client.account()
        with pytest.raises(InvalidArgumentError):
            acct.pay_fee(bad_fee)
        assert len(acct._want_list) == 0  # pyright: ignore[reportPrivateUsage]

        comp = client.component()
        with pytest.raises(InvalidArgumentError):
            comp.pay_fee(bad_fee)
        assert len(comp._want_list) == 0  # pyright: ignore[reportPrivateUsage]

        faucet = client.faucet()
        with pytest.raises(InvalidArgumentError):
            faucet.pay_fee(bad_fee)
        assert len(faucet._want_list) == 0  # pyright: ignore[reportPrivateUsage]

        funded_faucet = client.faucet().take_funds()
        with pytest.raises(InvalidArgumentError):
            funded_faucet.pay_fee(bad_fee)


async def test_account_public_transfer_rejects_bool_amount_and_cross_network_recipient(
    httpx_mock: HTTPXMock,
) -> None:
    mock_network(httpx_mock)
    local_recipient = OotleSecretKey.random(Network.LOCAL_NET).to_address()
    mainnet_recipient = OotleSecretKey.random(Network.MAIN_NET).to_address()

    async with AsyncOotleClient.connect("http://idx", wallet=_wallet()) as client:
        acct_bool = client.account()
        with pytest.raises(InvalidArgumentError):
            acct_bool.public_transfer(local_recipient, _RESOURCE, True)
        assert len(acct_bool._want_list) == 0  # pyright: ignore[reportPrivateUsage]

        acct_net = client.account()
        with pytest.raises(InvalidArgumentError, match="network"):
            acct_net.public_transfer(mainnet_recipient, _RESOURCE, 1_000)
        assert len(acct_net._want_list) == 0  # pyright: ignore[reportPrivateUsage]


async def test_account_publish_template_rejects_empty_blob(httpx_mock: HTTPXMock) -> None:
    mock_network(httpx_mock)
    async with AsyncOotleClient.connect("http://idx", wallet=_wallet()) as client:
        with pytest.raises(InvalidArgumentError, match="empty"):
            client.account().publish_template(b"")
        with pytest.raises(InvalidArgumentError, match="empty"):
            client.account().publish_template(TemplateBlob(blob=b""))


async def test_faucet_rejects_duplicate_take_funds_call(httpx_mock: HTTPXMock) -> None:
    mock_network(httpx_mock)
    async with AsyncOotleClient.connect("http://idx", wallet=_wallet()) as client:
        faucet = client.faucet().take_funds()
        with pytest.raises(InvalidArgumentError, match="take_funds"):
            faucet.take_funds()
