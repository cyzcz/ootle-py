"""Regression tests for ``_types._bor_value`` sentinel discrimination."""

from __future__ import annotations

from typing import Any

import pytest

from ootle._types._bor_value import BinaryTag, iter_object_keys_hex, iter_tagged_bytes


def _vault_tag(byte_val: str = "ab") -> dict[str, Any]:
    return {
        "@cbor": "tag",
        "tag": int(BinaryTag.VAULT_ID),
        "value": {"@cbor": "bytes", "hex": byte_val * 32},
    }


def test_plain_map_with_unknown_cbor_key_still_walks_children() -> None:
    """A native map holding an arbitrary '@cbor' entry must not hide sibling vaults."""
    state: dict[str, Any] = {
        "@cbor": "custom_schema_v1",
        "vault": _vault_tag("11"),
    }
    assert list(iter_object_keys_hex(state, BinaryTag.VAULT_ID)) == ["11" * 32]


def test_plain_map_with_extra_keys_beside_cbor_bytes_walks_children() -> None:
    """Only exact two-key @cbor:bytes envelopes are leaves; extra keys mark a plain map."""
    state: dict[str, Any] = {
        "@cbor": "bytes",
        "hex": "c0ffee",
        "vault": _vault_tag("22"),
    }
    assert list(iter_object_keys_hex(state, BinaryTag.VAULT_ID)) == ["22" * 32]


def test_plain_map_with_incomplete_cbor_tag_walks_children() -> None:
    """A map with '@cbor': 'tag' missing 'value' is not a tag sentinel."""
    state: dict[str, Any] = {
        "@cbor": "tag",
        "tag": 1,
        "nested": _vault_tag("33"),
    }
    assert list(iter_object_keys_hex(state, BinaryTag.VAULT_ID)) == ["33" * 32]


def test_bool_tag_field_does_not_match_integer_tag_one() -> None:
    """Python bool subclasses int (True == 1), so bool tag fields must be rejected."""
    node: dict[str, Any] = {
        "@cbor": "tag",
        "tag": True,
        "value": {"@cbor": "bytes", "hex": "44" * 32},
    }
    assert list(iter_tagged_bytes(node, 1)) == []


def test_iter_tagged_bytes_rejects_bool_want_argument() -> None:
    """Passing a bool as the target CBOR tag id raises TypeError."""
    node: dict[str, Any] = {
        "@cbor": "tag",
        "tag": 1,
        "value": {"@cbor": "bytes", "hex": "55" * 32},
    }
    with pytest.raises(TypeError, match="bool"):
        list(iter_tagged_bytes(node, True))


def test_bytes_payload_rejects_whitespace_padded_hex() -> None:
    """tari_bor hex encoding never contains whitespace; bytes.fromhex must not strip it."""
    spaced = " ".join(["ab"] * 32)
    node: dict[str, Any] = {
        "@cbor": "tag",
        "tag": int(BinaryTag.VAULT_ID),
        "value": {"@cbor": "bytes", "hex": spaced},
    }
    assert list(iter_object_keys_hex(node, BinaryTag.VAULT_ID)) == []
