"""Stealth statement carriers.

Mirrors the upstream wire shapes in
``crates/template_lib_types/src/stealth/statement.rs``:

- :class:`StealthInput` — a 32-byte Pedersen commitment plus ``SpendWitness``.
- :class:`StealthInputsStatement` — stealth inputs plus revealed-input amount.
- :class:`StealthOutputsStatement` — stealth outputs plus optional :class:`RevealedOutput`.
- :class:`StealthTransferStatement` — full transfer envelope (inputs, outputs,
  optional balance proof, and optional ``covenant_claims``).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Self, override

from ootle._types.stealth._json import (
    bytes_to_hex,
    dumps_stable,
    hex_to_bytes,
    optional_dict,
    require_amount,
    require_dict,
    require_list,
    validate_u128,
)
from ootle._types.stealth._proofs import BalanceProofSignature
from ootle._types.stealth._revealed import RevealedOutput
from ootle._types.stealth._unspent import StealthUnspentOutput
from ootle._types.stealth._witness import (
    StealthInput,
    as_element_dict,
    normalize_claims_tuple,
    parse_covenant_claims,
)


@dataclass(frozen=True, slots=True)
class StealthInputsStatement:
    """Input half of a stealth transfer."""

    inputs: tuple[StealthInput, ...]
    revealed_amount: int

    def __post_init__(self) -> None:
        validate_u128(self.revealed_amount, "revealed_amount")
        if not self.inputs and self.revealed_amount == 0:
            msg = "at least one input or a non-zero revealed amount must be provided"
            raise ValueError(msg)

    @classmethod
    def new_revealed_only(cls, amount: int) -> Self:
        """Match Rust ``StealthInputsStatement::new_revealed_only``."""
        return cls(inputs=(), revealed_amount=amount)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Self:
        inputs = tuple(
            StealthInput.from_json(as_element_dict(d, "inputs"))
            for d in require_list(data, "inputs")
        )
        return cls(inputs=inputs, revealed_amount=require_amount(data, "revealed_amount"))

    def to_json(self) -> dict[str, Any]:
        return {
            "inputs": [i.to_json() for i in self.inputs],
            "revealed_amount": self.revealed_amount,
        }


@dataclass(frozen=True, slots=True)
class StealthOutputsStatement:
    """Output half of a stealth transfer."""

    outputs: tuple[StealthUnspentOutput, ...]
    revealed_output: RevealedOutput | None
    agg_range_proof: bytes

    @property
    def revealed_output_amount(self) -> int:
        """The revealed amount, or ``0`` when there is no revealed output."""
        return 0 if self.revealed_output is None else self.revealed_output.amount

    @classmethod
    def new_revealed_only(cls, amount: int, receiver: bytes) -> Self:
        """Match Rust ``StealthOutputsStatement::new_revealed_only``."""
        return cls(
            outputs=(), revealed_output=RevealedOutput(amount, receiver), agg_range_proof=b""
        )

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Self:
        outputs = tuple(
            StealthUnspentOutput.from_json(as_element_dict(d, "outputs"))
            for d in require_list(data, "outputs")
        )
        proof_raw = data.get("agg_range_proof")
        if proof_raw is None:
            proof = b""
        elif isinstance(proof_raw, str):
            proof = hex_to_bytes(proof_raw)
        else:
            msg = "agg_range_proof must be a hex string when present"
            raise TypeError(msg)
        if "revealed_output" not in data:
            msg = "StealthOutputsStatement is missing 'revealed_output' (pre-0.42 shape?)"
            raise KeyError(msg)
        revealed = optional_dict(data, "revealed_output")
        return cls(
            outputs=outputs,
            revealed_output=None if revealed is None else RevealedOutput.from_json(revealed),
            agg_range_proof=proof,
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "outputs": [o.to_json() for o in self.outputs],
            "revealed_output": (
                None if self.revealed_output is None else self.revealed_output.to_json()
            ),
            "agg_range_proof": bytes_to_hex(self.agg_range_proof),
        }


@dataclass(frozen=True, slots=True)
class StealthTransferStatement:
    """Full stealth-transfer envelope."""

    inputs_statement: StealthInputsStatement
    outputs_statement: StealthOutputsStatement
    balance_proof: BalanceProofSignature | None = None
    covenant_claims: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if self.covenant_claims:
            object.__setattr__(
                self, "covenant_claims", normalize_claims_tuple(self.covenant_claims)
            )

    @override
    def __hash__(self) -> int:
        return hash(
            (
                self.inputs_statement,
                self.outputs_statement,
                self.balance_proof,
                dumps_stable(self.covenant_claims),
            )
        )

    @classmethod
    def revealed_only(cls, input_amount: int, output_amount: int, receiver: bytes) -> Self:
        """Match Rust ``StealthTransferStatement::revealed_only``."""
        return cls(
            inputs_statement=StealthInputsStatement.new_revealed_only(input_amount),
            outputs_statement=StealthOutputsStatement.new_revealed_only(output_amount, receiver),
            balance_proof=None,
        )

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Self:
        bp = optional_dict(data, "balance_proof")
        return cls(
            inputs_statement=StealthInputsStatement.from_json(
                require_dict(data, "inputs_statement")
            ),
            outputs_statement=StealthOutputsStatement.from_json(
                require_dict(data, "outputs_statement")
            ),
            balance_proof=None if bp is None else BalanceProofSignature.from_json(bp),
            covenant_claims=parse_covenant_claims(data),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "inputs_statement": self.inputs_statement.to_json(),
            "outputs_statement": self.outputs_statement.to_json(),
            "balance_proof": None if self.balance_proof is None else self.balance_proof.to_json(),
            "covenant_claims": [copy.deepcopy(c) for c in self.covenant_claims],
        }


__all__ = [
    "StealthInput",
    "StealthInputsStatement",
    "StealthOutputsStatement",
    "StealthTransferStatement",
]
