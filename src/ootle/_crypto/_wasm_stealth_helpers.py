"""Pure marshalling helpers for :class:`WasmStealthMethodsMixin`.

Split out of :mod:`ootle._crypto._wasm_stealth` so the mixin stays under
the 200-line ceiling. These functions touch no WASM state — they only
translate between :mod:`ootle._types.stealth` shapes and the flat byte
arguments the stealth exports consume.
"""

from __future__ import annotations

import json
from typing import Any, cast

from ootle._types.stealth import StealthOutputBody, UnspentOutput
from ootle.errors import InvalidArgumentError


def parse_output_body(output_body_json: str) -> tuple[bytes, bytes]:
    """Pull ``(sender_public_nonce, encrypted_data)`` out of a UTXO body.

    Accepts send-side shapes (:class:`~ootle._types.stealth.StealthUnspentOutput`
    or :class:`~ootle._types.stealth.UnspentOutput`, keyed by
    ``sender_public_nonce``) as well as persisted indexer substate shapes
    (``Utxo`` / ``UtxoOutput`` / :class:`~ootle._types.stealth.StealthOutputBody`,
    keyed by ``public_nonce`` without an inline commitment).
    """
    try:
        decoded: Any = json.loads(output_body_json)
    except ValueError as exc:
        msg = f"output body JSON is not valid JSON: {exc}"
        raise InvalidArgumentError(msg) from exc
    if not isinstance(decoded, dict):
        msg = "output body JSON must be an object"
        raise InvalidArgumentError(msg)
    inner = cast("dict[str, Any]", decoded)
    while isinstance(inner.get("output"), dict):
        inner = cast("dict[str, Any]", inner["output"])
    try:
        if "sender_public_nonce" in inner or "commitment" in inner:
            send_out = UnspentOutput.from_json(inner)
            return send_out.sender_public_nonce, send_out.encrypted_data.raw
        if "public_nonce" in inner:
            sub_out = StealthOutputBody.from_json(inner)
            return sub_out.public_nonce, sub_out.encrypted_data.raw
    except (KeyError, TypeError, ValueError) as exc:
        msg = f"invalid output body JSON: {exc}"
        raise InvalidArgumentError(msg) from exc
    msg = "output body JSON is missing 'sender_public_nonce' or 'public_nonce'"
    raise InvalidArgumentError(msg)
