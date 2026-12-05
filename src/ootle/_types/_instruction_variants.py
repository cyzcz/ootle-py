"""``Instruction`` enum variants.

Split out of :mod:`ootle._types.instructions` to keep individual files under
the project's 200-line ceiling. Imported and re-exported by ``instructions.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from ootle._types._instruction_args import (
        ComponentReference,
        InstructionArg,
        WorkspaceOffsetId,
    )
    from ootle._types.address import ResourceAddress, TemplateAddress
    from ootle._types.stealth import StealthTransferStatement

_OWNER_PK_LEN: Final[int] = 32
_WORKSPACE_ID_MAX: Final[int] = 0xFFFF
_BLOB_INDEX_MAX: Final[int] = 0xFF


def _obj(value: object) -> object:
    return value


@dataclass(frozen=True, slots=True)
class CallMethod:
    call: ComponentReference
    method: str
    args: tuple[InstructionArg, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "CallMethod": {
                "call": self.call.to_json(),
                "method": self.method,
                "args": [a.to_json() for a in self.args],
            }
        }


@dataclass(frozen=True, slots=True)
class PutLastInstructionOutputOnWorkspace:
    key: int

    def __post_init__(self) -> None:
        raw_key = _obj(self.key)
        if isinstance(raw_key, bool) or not isinstance(raw_key, int):
            msg = f"workspace key must be an int, got {type(raw_key).__name__}"
            raise TypeError(msg)
        if raw_key < 0 or raw_key > _WORKSPACE_ID_MAX:
            msg = f"workspace key must fit in a u16, got {raw_key}"
            raise ValueError(msg)

    def to_json(self) -> dict[str, Any]:
        return {"PutLastInstructionOutputOnWorkspace": {"key": self.key}}


@dataclass(frozen=True, slots=True)
class CreateAccount:
    owner_public_key: bytes
    bucket_workspace_id: WorkspaceOffsetId | None = None

    def __post_init__(self) -> None:
        raw_pk = _obj(self.owner_public_key)
        if not isinstance(raw_pk, bytes):
            msg = f"owner_public_key must be bytes, got {type(raw_pk).__name__}"
            raise TypeError(msg)
        if len(raw_pk) != _OWNER_PK_LEN:
            msg = f"owner_public_key must be {_OWNER_PK_LEN} bytes, got {len(raw_pk)}"
            raise ValueError(msg)

    def to_json(self) -> dict[str, Any]:
        return {
            "CreateAccount": {
                "owner_public_key": self.owner_public_key.hex(),
                "owner_rule": None,
                "access_rules": None,
                "bucket_workspace_id": (
                    self.bucket_workspace_id.to_json()
                    if self.bucket_workspace_id is not None
                    else None
                ),
            }
        }


@dataclass(frozen=True, slots=True)
class PayFeeFromBucket:
    bucket: WorkspaceOffsetId

    def to_json(self) -> dict[str, Any]:
        return {"PayFeeFromBucket": {"bucket": self.bucket.to_json()}}


@dataclass(frozen=True, slots=True)
class AuthorizeProof:
    """``Instruction::AuthorizeProof`` — open an authorization window over a workspace proof."""

    proof: WorkspaceOffsetId

    def to_json(self) -> dict[str, Any]:
        return {"AuthorizeProof": {"proof": self.proof.to_json()}}


@dataclass(frozen=True, slots=True)
class DropProofAuthorization:
    """``Instruction::DropProofAuthorization`` — close the window ``AuthorizeProof`` opened."""

    proof: WorkspaceOffsetId

    def to_json(self) -> dict[str, Any]:
        return {"DropProofAuthorization": {"proof": self.proof.to_json()}}


@dataclass(frozen=True, slots=True)
class CallFunction:
    """``Instruction::CallFunction`` — call a template function by name."""

    template_address: TemplateAddress
    function: str
    args: tuple[InstructionArg, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "CallFunction": {
                "address": str(self.template_address).removeprefix("template_"),
                "function": self.function,
                "args": [a.to_json() for a in self.args],
            }
        }


@dataclass(frozen=True, slots=True)
class PublishTemplate:
    """``Instruction::PublishTemplate`` — ``binary`` is a ``BlobIndex`` (u8) into ``blobs``."""

    binary: int
    metadata_hash: str | None = None

    def __post_init__(self) -> None:
        raw_bin = _obj(self.binary)
        if isinstance(raw_bin, bool) or not isinstance(raw_bin, int):
            msg = f"binary index must be an int, got {type(raw_bin).__name__}"
            raise TypeError(msg)
        if raw_bin < 0 or raw_bin > _BLOB_INDEX_MAX:
            msg = f"binary index must fit in a u8, got {raw_bin}"
            raise ValueError(msg)

    def to_json(self) -> dict[str, Any]:
        return {"PublishTemplate": {"binary": self.binary, "metadata_hash": self.metadata_hash}}


@dataclass(frozen=True, slots=True)
class StealthTransferInstruction:
    """``Instruction::StealthTransfer`` — confidential transfer wire instruction."""

    resource: ResourceAddress
    statement: StealthTransferStatement
    revealed_input_bucket: WorkspaceOffsetId | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "StealthTransfer": {
                "resource_address_ref": {"Address": str(self.resource)},
                "statement": self.statement.to_json(),
                "revealed_input_bucket": (
                    None
                    if self.revealed_input_bucket is None
                    else self.revealed_input_bucket.to_json()
                ),
            }
        }
