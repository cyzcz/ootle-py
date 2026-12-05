"""Shared JSON helpers for the stealth value types.

Carries:

- ``dumps_stable`` — pinned compact, sort-keys encoder. Every public
  ``to_json_bytes`` helper on a stealth type goes through this so the
  engine hashes the same bytes the Rust serde encoder would.
- ``hex_to_bytes`` / ``bytes_to_hex`` — Rust's ``serde_helpers::fixed_hex``
  emits lower-case hex with no ``0x`` prefix or whitespace.
- ``require_*`` / ``optional_*`` / ``validate_*`` extractors specialised to
  the stealth payload shapes.

Keep this module free of imports from sibling stealth modules — they
all depend on it.
"""

from __future__ import annotations

import json
from typing import Any, Final, cast

U64_MAX: Final[int] = (1 << 64) - 1
U128_MAX: Final[int] = (1 << 128) - 1


def hex_to_bytes(s: str) -> bytes:
    """Decode a hex string to ``bytes`` without ``0x`` prefix or whitespace."""
    if s.startswith(("0x", "0X")):
        msg = "hex string must not include a '0x' prefix"
        raise ValueError(msg)
    if any(ch.isspace() for ch in s):
        msg = "hex string must not contain whitespace"
        raise ValueError(msg)
    return bytes.fromhex(s)


def bytes_to_hex(b: bytes) -> str:
    """Encode bytes as lower-case hex with no prefix."""
    return b.hex()


def hex_field(payload: dict[str, Any], key: str, *, length: int | None = None) -> bytes:
    """Extract ``payload[key]`` as a hex string and decode to bytes."""
    raw = payload[key]
    if not isinstance(raw, str):
        msg = f"field {key!r} must be a hex string, got {type(raw).__name__}"
        raise TypeError(msg)
    decoded = hex_to_bytes(raw)
    if length is not None and len(decoded) != length:
        msg = f"field {key!r} must decode to {length} bytes, got {len(decoded)}"
        raise ValueError(msg)
    return decoded


def optional_hex_field(
    payload: dict[str, Any], key: str, *, length: int | None = None
) -> bytes | None:
    """Extract an optional hex string into bytes (``None`` if missing/null)."""
    if key not in payload or payload[key] is None:
        return None
    return hex_field(payload, key, length=length)


def _obj(value: object) -> object:
    return value


def validate_u64(value: int, field: str) -> None:
    """Assert ``value`` is a non-bool integer in ``[0, 2^64 - 1]``."""
    raw = _obj(value)
    if isinstance(raw, bool) or not isinstance(raw, int):
        msg = f"{field} must be an int, got {type(raw).__name__}"
        raise TypeError(msg)
    if raw < 0:
        msg = f"{field} must be non-negative, got {raw}"
        raise ValueError(msg)
    if raw > U64_MAX:
        msg = f"{field} overflows u64, got {raw}"
        raise ValueError(msg)


def validate_u128(value: int, field: str, *, positive: bool = False) -> None:
    """Assert ``value`` is a non-bool integer in ``[0, 2^128 - 1]`` (or ``>= 1``)."""
    raw = _obj(value)
    if isinstance(raw, bool) or not isinstance(raw, int):
        msg = f"{field} must be an int, got {type(raw).__name__}"
        raise TypeError(msg)
    if positive and raw <= 0:
        msg = f"{field} must be positive, got {raw}"
        raise ValueError(msg)
    if raw < 0:
        msg = f"{field} must be non-negative, got {raw}"
        raise ValueError(msg)
    if raw > U128_MAX:
        msg = f"{field} overflows u128, got {raw}"
        raise ValueError(msg)


def _parse_int_or_str(payload: dict[str, Any], key: str, label: str) -> int:
    value = payload[key]
    if isinstance(value, bool):
        msg = f"field {key!r} must be an integer {label}, got bool"
        raise TypeError(msg)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        if not value or value.strip() != value:
            msg = f"field {key!r} must be an integer {label}, got {value!r}"
            raise TypeError(msg)
        try:
            return int(value, 10)
        except ValueError as exc:
            msg = f"field {key!r} must be an integer {label}, got {value!r}"
            raise TypeError(msg) from exc
    msg = f"field {key!r} must be an int or stringified int, got {type(value).__name__}"
    raise TypeError(msg)


def require_int(payload: dict[str, Any], key: str) -> int:
    """Return ``payload[key]`` as a Python ``int`` (rejecting ``bool``)."""
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int):
        msg = f"field {key!r} must be an int, got {type(value).__name__}"
        raise TypeError(msg)
    return value


def require_u64(payload: dict[str, Any], key: str) -> int:
    """Return a ``u64`` field as ``int``, accepting ``int`` or stringified decimal."""
    parsed = _parse_int_or_str(payload, key, "u64")
    validate_u64(parsed, f"field {key!r}")
    return parsed


def require_amount(payload: dict[str, Any], key: str) -> int:
    """Return an ``Amount`` (``u128``) field as ``int``, accepting ``int`` or ``str``."""
    parsed = _parse_int_or_str(payload, key, "amount")
    validate_u128(parsed, f"field {key!r}")
    return parsed


def optional_int(payload: dict[str, Any], key: str) -> int | None:
    """Return ``payload[key]`` as ``int`` if present, else ``None``."""
    if key not in payload or payload[key] is None:
        return None
    return require_int(payload, key)


def require_list(payload: dict[str, Any], key: str) -> list[Any]:
    """Return ``payload[key]`` as a list."""
    value = payload[key]
    if not isinstance(value, list):
        msg = f"field {key!r} must be an array, got {type(value).__name__}"
        raise TypeError(msg)
    return cast("list[Any]", value)


def require_dict(payload: dict[str, Any], key: str) -> dict[str, Any]:
    """Return ``payload[key]`` as a dict."""
    value = payload[key]
    if not isinstance(value, dict):
        msg = f"field {key!r} must be an object, got {type(value).__name__}"
        raise TypeError(msg)
    return cast("dict[str, Any]", value)


def optional_dict(payload: dict[str, Any], key: str) -> dict[str, Any] | None:
    """Return ``payload[key]`` as a dict when present and non-null."""
    if key not in payload or payload[key] is None:
        return None
    return require_dict(payload, key)


def dumps_stable(value: Any) -> bytes:
    """Return a byte-stable JSON encoding of ``value``."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
