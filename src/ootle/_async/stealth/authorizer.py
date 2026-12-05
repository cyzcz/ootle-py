"""``AsyncWalletStealthAuthorizer`` — ``Signer``-shaped stealth adapter.

Mirrors TS ``WalletStealthAuthorizer`` and Rust ``StealthTransfer::prepare``
(``crates/wallet/ootle-rs/src/stealth/builder.rs``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Self, cast

from ootle._async._offload import offload
from ootle._async.stealth._authorizer_helpers import (
    build_signature_requirements,
    fetch_stealth_input_bodies,
    patch_stealth_statement,
)
from ootle._async.stealth._authorizer_sign import (
    create_stealth_authorizations,
    resolve_default_signer,
)
from ootle._async.stealth._builder_helpers import collect_input_signers
from ootle._async.stealth._spec import StealthTransferSpec
from ootle._async.stealth._view_secret import resolve_view_secret
from ootle._crypto import ensure_stealth_capable
from ootle._stealth_balance_proof import sign_balance_proof
from ootle._types.stealth import Mask, StealthTransferStatement
from ootle._types.transaction import UnsignedTransaction

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from ootle._async.client import AsyncOotleClient
    from ootle._crypto import CryptoProvider
    from ootle._crypto._stealth_provider import StealthCryptoProvider
    from ootle._signing import Signer, StealthSpendCrypto
    from ootle._types.address import Address
    from ootle._types.transaction import TransactionAuthorization
    from ootle.wallet import OotleWallet


_ZERO_MASK = b"\x00" * 32


class AsyncWalletStealthAuthorizer:
    """``Signer``-shaped authorizer for a stealth transfer.

    Call :meth:`prepare` against the live client to hydrate the balance
    proof, then fold :meth:`create_authorizations` and seal via the wallet.
    """

    __slots__ = (
        "_must_sign_with_account_key",
        "_signers_snapshot",
        "_spec",
        "_view_secret",
        "_wallet",
    )

    def __init__(
        self,
        wallet: OotleWallet,
        spec: StealthTransferSpec,
        *,
        must_sign_with_account_key: bool = True,
        view_secret: bytes | None = None,
    ) -> None:
        self._wallet = wallet
        self._signers_snapshot = dict(wallet.signers)
        self._spec = spec
        self._must_sign_with_account_key = must_sign_with_account_key
        self._view_secret = resolve_view_secret(spec, view_secret)

    @classmethod
    def from_spec(
        cls,
        wallet: OotleWallet,
        spec: StealthTransferSpec,
        *,
        view_secret: bytes | None = None,
    ) -> Self:
        """Build an authorizer from ``spec``; ``view_secret`` decrypts stealth inputs."""
        return cls(wallet, spec, must_sign_with_account_key=True, view_secret=view_secret)

    @property
    def spec(self) -> StealthTransferSpec:
        """The (possibly post-prepare) :class:`StealthTransferSpec`."""
        return self._spec

    def address(self) -> Address:
        """:class:`Signer` Protocol — defers to the wallet's default address."""
        return self._wallet.default_address

    async def prepare(self, client: AsyncOotleClient) -> StealthTransferSpec:
        """Hydrate the spec with balance proof + signature requirements.

        Mirrors Rust ``StealthTransfer::prepare`` lines 62-214: fetch
        stealth-input substates → aggregate input mask → sign balance
        proof → validate → patch the unsigned-tx JSON. Returns (and
        caches) the new :class:`StealthTransferSpec`.
        """
        crypto = self._stealth_crypto(client)
        inputs = collect_input_signers(self._spec.state)
        resolution = await fetch_stealth_input_bodies(
            client=client,
            resource=self._spec.state.resource,
            inputs=inputs,
            crypto=crypto,
            view_secret=self._view_secret,
        )
        statement = await self._sign_balance_proof(crypto, resolution.agg_input_mask)
        await offload(lambda: crypto.validate_transfer(statement))
        new_unsigned = UnsignedTransaction(
            json=patch_stealth_statement(self._spec.unsigned.json, statement)
        )
        sig_reqs = build_signature_requirements(
            must_sign_with_account_key=self._must_sign_with_account_key,
            required=resolution.required_signers,
        )
        self._spec = StealthTransferSpec(
            unsigned=new_unsigned,
            statement=statement,
            signature_requirements=sig_reqs,
            output_mask=self._spec.output_mask,
            state=self._spec.state,
        )
        return self._spec

    async def _sign_balance_proof(
        self, crypto: StealthCryptoProvider, agg_input_mask: Mask
    ) -> StealthTransferStatement:
        """Sign the inputs == outputs balance proof and fold it into the statement."""
        statement = self._spec.statement
        if not statement.inputs_statement.inputs and not statement.outputs_statement.outputs:
            return statement
        output_mask = self._spec.output_mask or Mask(_ZERO_MASK)
        proof = await offload(
            lambda: sign_balance_proof(
                crypto,
                input_mask=agg_input_mask,
                output_mask=output_mask,
                inputs_statement=statement.inputs_statement,
                outputs_statement=statement.outputs_statement,
            )
        )
        return StealthTransferStatement(
            inputs_statement=statement.inputs_statement,
            outputs_statement=statement.outputs_statement,
            balance_proof=proof,
        )

    async def create_authorizations(
        self, client: AsyncOotleClient, *, external_authorizers: Iterable[bytes] = ()
    ) -> tuple[TransactionAuthorization, ...]:
        """Sign each spent stealth input with its one-time spend key.

        Call after :meth:`prepare` and fold the result into the request you
        seal; ``external_authorizers`` lists other authorization keys folded in.
        """
        crypto = cast("StealthSpendCrypto", self._stealth_crypto(client))
        return await create_stealth_authorizations(
            self._wallet,
            self._spec,
            crypto,
            external_authorizers=external_authorizers,
            fallback_signers=self._signers_snapshot,
            self_ref=self,
        )

    def add_signature(
        self,
        tx_json: str,
        seal_pk: bytes,
        authorizers: Sequence[bytes],
        *,
        crypto: CryptoProvider,
    ) -> str:
        """Add the account-key signature, unless explicitly skipped."""
        if not self._must_sign_with_account_key:
            return tx_json
        return self._default_signer().add_signature(tx_json, seal_pk, authorizers, crypto=crypto)

    def seal(self, tx_json: str, *, crypto: CryptoProvider) -> str:
        """Seal with the wallet's default signer (TS authorizer does the same)."""
        return self._default_signer().seal(tx_json, crypto=crypto)

    def _default_signer(self) -> Signer:
        return resolve_default_signer(self._wallet, self._signers_snapshot, self)

    def _stealth_crypto(self, client: AsyncOotleClient) -> StealthCryptoProvider:
        """Resolve the client's stealth provider, defaulting to the WASM bridge."""
        return cast(
            "StealthCryptoProvider",
            ensure_stealth_capable(client._crypto),  # pyright: ignore[reportPrivateUsage]  # internal access
        )
