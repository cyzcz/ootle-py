"""``StealthInput`` plus validation helpers for witnesses and covenant claims.

Split out of :mod:`ootle._types.stealth.statements` so both modules stay well
below the 200-line ceiling while preserving TIP-0006 ``SpendWitness``
(``"KeyPath"`` or ``{"ScriptPath": …}``) and ``covenant_claims`` across JSON
round-trips.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Final, Literal, Self, cast, override

from ootle._types.stealth._json import bytes_to_hex, dumps_stable, hex_field

_PEDERSEN_COMMITMENT_LEN: Final[int] = 32

SpendWitnessShape = Literal["KeyPath"] | dict[str, Any]


def as_element_dict(value: object, context: str) -> dict[str, Any]:
    """Require *value* to be a JSON object inside an array field."""
    if not isinstance(value, dict):
        msg = f"{context} entry must be an object, got {type(value).__name__}"
        raise TypeError(msg)
    return cast("dict[str, Any]", value)


def normalize_witness(raw: object) -> SpendWitnessShape:
    """Validate and copy a wire ``SpendWitness`` value."""
    if raw == "KeyPath":
        return "KeyPath"
    if isinstance(raw, dict):
        obj = cast("dict[str, Any]", raw)
        if set(obj) == {"ScriptPath"} and isinstance(obj["ScriptPath"], dict):
            return copy.deepcopy(obj)
        msg = "witness object must have the shape {'ScriptPath': {...}}"
        raise ValueError(msg)
    msg = f"witness must be 'KeyPath' or a ScriptPath object, got {type(raw).__name__}"
    raise TypeError(msg)


def clone_witness(witness: SpendWitnessShape) -> SpendWitnessShape:
    """Return a detached JSON-ready copy of *witness*."""
    return "KeyPath" if witness == "KeyPath" else copy.deepcopy(witness)


def parse_covenant_claims(data: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    """Extract optional ``covenant_claims`` as an immutable tuple of dicts."""
    if "covenant_claims" not in data or data["covenant_claims"] is None:
        return ()
    raw = data["covenant_claims"]
    if not isinstance(raw, list):
        msg = f"field 'covenant_claims' must be an array, got {type(raw).__name__}"
        raise TypeError(msg)
    items = cast("list[Any]", raw)
    return tuple(copy.deepcopy(as_element_dict(item, "covenant_claims")) for item in items)


def normalize_claims_tuple(
    claims: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Validate and detach caller-supplied ``covenant_claims``."""
    return tuple(copy.deepcopy(as_element_dict(item, "covenant_claims")) for item in claims)


@dataclass(frozen=True, slots=True)
class StealthInput:
    """A reference to a stealth UTXO to be spent (key path or script path)."""

    commitment: bytes
    witness: SpendWitnessShape = "KeyPath"

    def __post_init__(self) -> None:
        if len(self.commitment) != _PEDERSEN_COMMITMENT_LEN:
            msg = (
                f"StealthInput.commitment must be {_PEDERSEN_COMMITMENT_LEN} bytes, "
                f"got {len(self.commitment)}"
            )
            raise ValueError(msg)
        object.__setattr__(self, "witness", normalize_witness(self.witness))

    @override
    def __hash__(self) -> int:
        return hash((self.commitment, dumps_stable(self.witness)))

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Self:
        if "witness" not in data:
            msg = "StealthInput is missing required 'witness' field"
            raise KeyError(msg)
        return cls(
            commitment=hex_field(data, "commitment", length=_PEDERSEN_COMMITMENT_LEN),
            witness=normalize_witness(data["witness"]),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "commitment": bytes_to_hex(self.commitment),
            "witness": clone_witness(self.witness),
        }
