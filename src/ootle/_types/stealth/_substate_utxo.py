"""Engine-side stealth UTXO substate carriers.

Distinct from the *send-side* :mod:`ootle._types.stealth._unspent` types, which
mirror ``template_lib_types::UnspentOutput`` — the shape we put *into* an
outgoing ``StealthTransferStatement``. This module mirrors the *persisted
substate* the indexer returns: ``engine_types::Utxo`` → ``UtxoOutput`` →
``OutputBody`` (``crates/engine_types/src/crypto/output.rs``).

The two shapes differ on the wire:

- the body carries ``public_nonce`` (not ``sender_public_nonce``);
- there is **no commitment** in the body — it is derived and lives in the
  substate id (``utxo_<resource>_<commitment_hex>``);
- ``viewable_balance`` is the 2-field ElGamal ciphertext
  (``ElgamalVerifiableBalanceBytes``) the engine keeps for viewable resources;
  the full :class:`ViewableBalanceProof` is verified at submission and dropped.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Self

from ootle._types.stealth._json import (
    bytes_to_hex,
    hex_field,
    optional_dict,
    require_u64,
    validate_u64,
)
from ootle._types.stealth.encrypted_data import EncryptedData

_RISTRETTO_PUBLIC_KEY_LEN: Final[int] = 32


def _check_pk_bytes(value: bytes, field: str) -> None:
    if len(value) != _RISTRETTO_PUBLIC_KEY_LEN:
        msg = f"{field} must be {_RISTRETTO_PUBLIC_KEY_LEN} bytes, got {len(value)}"
        raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class ElgamalVerifiableBalance:
    """On-chain ElGamal viewable-balance ciphertext (``ElgamalVerifiableBalanceBytes``)."""

    encrypted: bytes
    public_nonce: bytes

    def __post_init__(self) -> None:
        _check_pk_bytes(self.encrypted, "encrypted")
        _check_pk_bytes(self.public_nonce, "public_nonce")

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Self:
        return cls(
            encrypted=hex_field(data, "encrypted", length=_RISTRETTO_PUBLIC_KEY_LEN),
            public_nonce=hex_field(data, "public_nonce", length=_RISTRETTO_PUBLIC_KEY_LEN),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "encrypted": bytes_to_hex(self.encrypted),
            "public_nonce": bytes_to_hex(self.public_nonce),
        }


@dataclass(frozen=True, slots=True)
class StealthOutputBody:
    """Engine substate UTXO body (``engine_types::crypto::OutputBody``).

    The commitment is *not* a field — derive it from the substate id. Use
    :meth:`from_json` on the inner ``Utxo.output.output`` object.
    """

    public_nonce: bytes
    encrypted_data: EncryptedData
    minimum_value_promise: int
    viewable_balance: ElgamalVerifiableBalance | None = None

    def __post_init__(self) -> None:
        _check_pk_bytes(self.public_nonce, "public_nonce")
        validate_u64(self.minimum_value_promise, "minimum_value_promise")

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Self:
        encrypted = data.get("encrypted_data")
        if not isinstance(encrypted, str):
            msg = "encrypted_data must be a hex string"
            raise TypeError(msg)
        vb = optional_dict(data, "viewable_balance")
        return cls(
            public_nonce=hex_field(data, "public_nonce", length=_RISTRETTO_PUBLIC_KEY_LEN),
            encrypted_data=EncryptedData.from_json(encrypted),
            minimum_value_promise=require_u64(data, "minimum_value_promise"),
            viewable_balance=None if vb is None else ElgamalVerifiableBalance.from_json(vb),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "public_nonce": bytes_to_hex(self.public_nonce),
            "encrypted_data": self.encrypted_data.to_json(),
            "minimum_value_promise": self.minimum_value_promise,
            "viewable_balance": (
                None if self.viewable_balance is None else self.viewable_balance.to_json()
            ),
        }
