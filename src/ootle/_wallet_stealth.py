"""Stealth read helpers exposed on :class:`OotleWallet`.

Kept in a sibling module so ``wallet.py`` stays under the 200-line
ceiling. The two helpers route through the wallet's configured
stealth :class:`~ootle._crypto._stealth_provider.StealthCryptoProvider`
(set via :class:`OotleWallet` ``crypto=`` ctor kwarg or
:meth:`OotleWallet.set_crypto`).

- :func:`decrypt_input_data` mirrors Rust ``WalletProvider::decrypt_input_data``
  — given a commitment and the encrypted blob from a stealth UTXO,
  return a :class:`DecryptedData` carrier with the mask + value.
- :func:`generate_outputs_statement` drives the public faucet stealth path
  (``IAsyncFaucet.take_funds_stealth``). It produces the output half via the
  provider's bulletproof + viewable-balance-proof pipeline, derives the
  matching revealed input (Σ stealth outputs + revealed output), signs the
  ``inputs == outputs`` balance proof when stealth outputs are present, and
  validates the resulting envelope via ``validate_transfer``.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Final, cast

from ootle._crypto import ensure_stealth_capable
from ootle._stealth_balance_proof import sign_balance_proof
from ootle._types.stealth import (
    Mask,
    RevealedOutput,
    StealthInputsStatement,
    StealthTransferStatement,
)
from ootle.errors import InvalidArgumentError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ootle._crypto._stealth_provider import StealthCryptoProvider
    from ootle._types.stealth import DecryptedData, EncryptedData, Output


_KEY_LEN: Final[int] = 32
_ZERO_BYTES: Final[bytes] = b"\x00" * _KEY_LEN
_ZERO_INPUT_MASK = Mask(_ZERO_BYTES)


def decrypt_input_data(
    crypto: object,
    commitment: bytes,
    encrypted_input: EncryptedData,
    *,
    sender_public_nonce: bytes,
    view_secret: bytes,
    skip_memo: bool = False,
) -> DecryptedData:
    """Decrypt the AEAD payload of a stealth UTXO this wallet owns."""
    stealth = _require(crypto)
    if len(commitment) != _KEY_LEN:
        msg = f"commitment must be {_KEY_LEN} bytes, got {len(commitment)}"
        raise InvalidArgumentError(msg)
    if encrypted_input.is_empty:
        msg = "encrypted_input must not be empty"
        raise InvalidArgumentError(msg)
    if len(sender_public_nonce) != _KEY_LEN:
        msg = f"sender_public_nonce must be {_KEY_LEN} bytes, got {len(sender_public_nonce)}"
        raise InvalidArgumentError(msg)
    if len(view_secret) != _KEY_LEN or view_secret == _ZERO_BYTES:
        msg = f"view_secret must be a non-zero {_KEY_LEN}-byte scalar"
        raise InvalidArgumentError(msg)
    body = json.dumps(
        {
            "commitment": commitment.hex(),
            "sender_public_nonce": sender_public_nonce.hex(),
            "encrypted_data": encrypted_input.to_json(),
            "minimum_value_promise": 0,
        }
    )
    return stealth.unblind_output(
        commitment=commitment,
        output_body_json=body,
        view_secret=view_secret,
        skip_memo=skip_memo,
    )


def generate_outputs_statement(
    crypto: object,
    specs: Sequence[Output],
    revealed: int,
    receiver: bytes | None,
) -> StealthTransferStatement:
    """Produce a complete :class:`StealthTransferStatement` for the faucet path."""
    stealth = _require(crypto)
    if isinstance(revealed, bool):
        msg = "generate_outputs_statement: revealed must be an int, not bool"
        raise TypeError(msg)
    if revealed < 0:
        msg = f"generate_outputs_statement: revealed must not be negative, got {revealed}"
        raise ValueError(msg)
    if revealed == 0 and not specs:
        msg = "generate_outputs_statement: need at least one output or a positive revealed amount"
        raise ValueError(msg)
    if len({o.resource_address for o in specs}) > 1:
        msg = "generate_outputs_statement: all outputs must share one resource_address"
        raise InvalidArgumentError(msg)
    revealed_output = None
    if revealed > 0:
        if receiver is None:
            msg = "generate_outputs_statement: a revealed output needs a receiver"
            raise ValueError(msg)
        revealed_output = RevealedOutput(revealed, receiver)
    result = stealth.generate_outputs_statement(specs, revealed_output)
    revealed_input = sum(o.amount for o in specs) + revealed
    inputs_statement = StealthInputsStatement.new_revealed_only(revealed_input)
    balance_proof = None
    if result.statement.outputs:
        balance_proof = sign_balance_proof(
            stealth,
            input_mask=_ZERO_INPUT_MASK,
            output_mask=result.output_mask,
            inputs_statement=inputs_statement,
            outputs_statement=result.statement,
        )
    statement = StealthTransferStatement(
        inputs_statement=inputs_statement,
        outputs_statement=result.statement,
        balance_proof=balance_proof,
    )
    stealth.validate_transfer(statement)
    return statement


def _require(crypto: object) -> StealthCryptoProvider:
    """Resolve the wallet's stealth provider, defaulting to the WASM bridge."""
    return cast("StealthCryptoProvider", ensure_stealth_capable(crypto))
