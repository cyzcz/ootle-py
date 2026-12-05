"""Regression tests for instruction invariants, Metadata immutability, and proof windows."""

from __future__ import annotations

import json

import pytest

from ootle._instructions import Arg, metadata, workspace
from ootle._transaction_builder import TransactionBuilder
from ootle._types._instruction_variants import (
    CreateAccount,
    PublishTemplate,
    PutLastInstructionOutputOnWorkspace,
)
from ootle._types.substate import SubstateId, SubstateRequirement
from ootle.errors import InvalidArgumentError


def test_metadata_rejects_non_string_keys_and_values() -> None:
    """Metadata maps directly to BTreeMap<String, String>; non-strings must fail early."""
    with pytest.raises(InvalidArgumentError):
        metadata({"decimals": 6})  # pyright: ignore[reportArgumentType]
    with pytest.raises(InvalidArgumentError):
        metadata({1: "one"})  # pyright: ignore[reportArgumentType]
    with pytest.raises(InvalidArgumentError):
        Arg.Metadata(entries={"flag": True})  # pyright: ignore[reportArgumentType]


def test_arg_metadata_copies_source_dict_and_is_hashable() -> None:
    """Mutating caller dict after Arg.Metadata(d) must not mutate frozen Arg.Metadata."""
    raw = {"name": "Tari"}
    arg = Arg.Metadata(entries=raw)
    raw["name"] = "Mutated"
    assert arg.entries["name"] == "Tari"
    same = metadata(name="Tari")
    assert arg == same
    assert hash(arg) == hash(same)
    assert len({arg, same}) == 1


def test_workspace_rejects_non_string_label() -> None:
    with pytest.raises(InvalidArgumentError):
        workspace(123)  # pyright: ignore[reportArgumentType]


def test_instruction_variants_enforce_key_and_index_bounds() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        CreateAccount(owner_public_key=b"\xaa" * 31)
    with pytest.raises(TypeError, match="bool"):
        PublishTemplate(binary=True)
    with pytest.raises(ValueError, match="u8"):
        PublishTemplate(binary=256)
    with pytest.raises(ValueError, match="u8"):
        PublishTemplate(binary=-1)
    with pytest.raises(TypeError, match="bool"):
        PutLastInstructionOutputOnWorkspace(key=True)
    with pytest.raises(ValueError, match="u16"):
        PutLastInstructionOutputOnWorkspace(key=70_000)


def test_with_authorized_proof_emits_balanced_window() -> None:
    builder = (
        TransactionBuilder(0x10)
        .with_max_epoch(10)
        .call_method("component_a", "create_proof")
        .put_last_instruction_output_on_workspace("badge")
        .authorize_proof("badge")
        .drop_proof_authorization("badge")
        .with_authorized_proof(
            "badge",
            lambda b: b.call_method(
                "component_b", "protected"
            ).put_last_instruction_output_on_workspace("inner_out"),
        )
    )
    body = json.loads(builder.build_unsigned().json)
    instructions = body["instructions"]
    assert instructions[2] == {"AuthorizeProof": {"proof": {"id": 0, "offset": None}}}
    assert instructions[3] == {"DropProofAuthorization": {"proof": {"id": 0, "offset": None}}}
    assert instructions[4] == {"AuthorizeProof": {"proof": {"id": 0, "offset": None}}}
    assert instructions[5]["CallMethod"]["method"] == "protected"
    assert instructions[6] == {"PutLastInstructionOutputOnWorkspace": {"key": 1}}
    assert instructions[7] == {"DropProofAuthorization": {"proof": {"id": 0, "offset": None}}}


def test_with_authorized_proof_rolls_back_on_callback_exception() -> None:
    """An exception inside f(builder) must not leave an unclosed AuthorizeProof window."""
    builder = (
        TransactionBuilder(0x10)
        .with_max_epoch(10)
        .call_method("component_a", "create_proof")
        .put_last_instruction_output_on_workspace("badge")
    )

    def _failing(b: TransactionBuilder) -> TransactionBuilder:
        b.call_method("component_b", "half_done")
        b.put_last_instruction_output_on_workspace("temp_slot")
        b.add_input(SubstateRequirement(id=SubstateId("component_temp")))
        msg = "boom inside proof window"
        raise RuntimeError(msg)

    with pytest.raises(RuntimeError, match="boom inside proof window"):
        builder.with_authorized_proof("badge", _failing)

    body = json.loads(builder.build_unsigned().json)
    assert len(body["instructions"]) == 2
    assert body["inputs"] == []
    # 'temp_slot' was rolled back so it can be cleanly allocated now at id 1.
    builder.put_last_instruction_output_on_workspace("temp_slot")
    body_after = json.loads(builder.build_unsigned().json)
    assert body_after["instructions"][2] == {"PutLastInstructionOutputOnWorkspace": {"key": 1}}
