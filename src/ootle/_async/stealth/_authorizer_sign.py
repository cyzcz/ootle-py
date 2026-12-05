"""Stealth-input spend signing for :class:`AsyncWalletStealthAuthorizer`.

Split out of ``authorizer.py`` to respect the 200-line ceiling. Mirrors
Rust ``WalletStealthAuthorizer::create_authorizations``
(:file:`crates/wallet/ootle-rs/src/wallet/stealth.rs`): every spent
stealth-input UTXO carries ``auth: Key(<one-time pk>)``, so
the transaction must include a signature from the matching one-time
secret. Each required signer derives that secret from the UTXO's sender
``public_nonce`` and its account secret (see
:meth:`ootle._signing.LocalSigner.add_stealth_signature`) and signs the
unsigned transaction, committing to the account seal key and the full
authorizer set: the external authorizers, every one-time key, and the
wallet's co-signers (plus the default account key when ``main_signer``
is not ``"SealSigner"``).
"""

from __future__ import annotations

import json
from functools import partial
from typing import TYPE_CHECKING, cast

from ootle._async._offload import offload
from ootle._signing import Signer, StealthSigner
from ootle._types.transaction import TransactionAuthorization
from ootle._wallet_seal import authorizer_set
from ootle.errors import InvalidArgumentError, KeyProviderNotFoundError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from ootle._async.stealth._spec import StealthTransferSpec
    from ootle._signing import StealthSpendCrypto
    from ootle._types.address import Address
    from ootle.wallet import OotleWallet


async def create_stealth_authorizations(
    wallet: OotleWallet,
    spec: StealthTransferSpec,
    crypto: StealthSpendCrypto,
    *,
    external_authorizers: Iterable[bytes] = (),
    fallback_signers: Mapping[Address, Signer] | None = None,
    self_ref: object | None = None,
) -> tuple[TransactionAuthorization, ...]:
    """Produce one stealth-key authorization per spent stealth input.

    Raises:
        NotImplementedError: A one-time stealth key must seal the
            transaction (the pure-stealth seal path is not yet supported).
        KeyProviderNotFoundError: No signer is registered for a required
            stealth signer's address.
        InvalidArgumentError: Stealth inputs have not been hydrated by
            ``prepare()``, or a registered signer cannot sign stealth inputs.
    """
    reqs = spec.signature_requirements
    if reqs.seal_signer() is not None:
        msg = "sealing a stealth transfer with a one-time stealth key is not supported yet"
        raise NotImplementedError(msg)
    if spec.statement.inputs_statement.inputs and (
        reqs.is_empty() or spec.statement.balance_proof is None
    ):
        msg = "stealth inputs require prepare() before create_authorizations()"
        raise InvalidArgumentError(msg)
    seal_pk = wallet.default_address.owner_pk
    unsigned_json = spec.unsigned.json
    signers = [
        (
            _stealth_signer_for(
                wallet, r.signer, fallback_signers=fallback_signers, self_ref=self_ref
            ),
            r.public_nonce,
        )
        for r in reqs.other_signers()
    ]
    if not signers:
        return ()
    own = [s.stealth_public_key(nonce, crypto=crypto) for s, nonce in signers]
    default_auth = (seal_pk,) if _needs_default_authorizer(unsigned_json) else ()
    keys = authorizer_set(external_authorizers, own, wallet.cosigner_keys(), default_auth)
    auths: list[TransactionAuthorization] = []
    for signer, nonce in signers:
        signed = await offload(
            partial(
                signer.add_stealth_signature, unsigned_json, nonce, seal_pk, keys, crypto=crypto
            )
        )
        auths.append(TransactionAuthorization(json=signed))
    return tuple(auths)


def resolve_default_signer(
    wallet: OotleWallet,
    fallback_signers: Mapping[Address, Signer],
    self_ref: object,
) -> Signer:
    """Resolve ``wallet``'s underlying default signer without recursing into ``self_ref``."""
    addr = wallet.default_address
    live = wallet.signers.get(addr)
    if live is not None and live is not self_ref:
        return live
    prior = fallback_signers.get(addr)
    if prior is not None and prior is not self_ref:
        return prior
    msg = f"no underlying signer registered for {addr.bech32m}"
    raise KeyProviderNotFoundError(msg, address=addr)


def _stealth_signer_for(
    wallet: OotleWallet,
    address: Address,
    *,
    fallback_signers: Mapping[Address, Signer] | None = None,
    self_ref: object | None = None,
) -> StealthSigner:
    """Resolve the registered signer for ``address`` and narrow it to a stealth signer."""
    signer = wallet.signers.get(address)
    if signer is self_ref and fallback_signers is not None:
        signer = fallback_signers.get(address)
    if signer is None:
        msg = f"no signer registered for {address.bech32m}"
        raise KeyProviderNotFoundError(msg, address=address)
    if not isinstance(signer, StealthSigner):
        msg = f"signer for {address.bech32m} cannot sign stealth inputs"
        raise InvalidArgumentError(msg)
    return signer


def _needs_default_authorizer(unsigned_json: str) -> bool:
    """Return ``True`` when ``main_signer`` is not ``"SealSigner"``."""
    try:
        doc: object = json.loads(unsigned_json)
    except ValueError:
        return False
    if not isinstance(doc, dict):
        return False
    main_signer = cast("dict[str, object]", doc).get("main_signer", "SealSigner")
    return main_signer != "SealSigner"
