"""Regression tests for WASM provider authorizer boundaries and ABI cleanup."""

from __future__ import annotations

from typing import Any

import pytest
import wasmtime

from ootle._crypto import CryptoProvider
from ootle._crypto._bridge import Bridge, _abi
from ootle._transaction_builder import TransactionBuilder
from ootle._types.network import Network
from ootle.errors import CryptoBridgeError


def _unsigned_json() -> str:
    return TransactionBuilder(Network.LOCAL_NET).with_max_epoch(5).build_unsigned().json


def test_hash_unsigned_transaction_rejects_uneven_authorizer_chunks(crypto: CryptoProvider) -> None:
    """Uneven byte slices summing to 64 bytes must not fuse across key boundaries."""
    _, pk_a = crypto.generate_keypair()
    _, pk_b = crypto.generate_keypair()
    uneven = [pk_a[:30], pk_a[30:] + pk_b]
    with pytest.raises(CryptoBridgeError) as exc:
        crypto.hash_unsigned_transaction(_unsigned_json(), pk_a, uneven)
    assert exc.value.context == "hash_unsigned_transaction"


def test_hash_unsigned_transaction_rejects_empty_authorizer_entry(crypto: CryptoProvider) -> None:
    """An empty bytes element must not silently disappear during concatenation."""
    _, pk_a = crypto.generate_keypair()
    with pytest.raises(CryptoBridgeError) as exc:
        crypto.hash_unsigned_transaction(_unsigned_json(), pk_a, [b"", pk_a])
    assert exc.value.context == "hash_unsigned_transaction"


def test_hash_unsigned_transaction_rejects_bare_bytes_argument(crypto: CryptoProvider) -> None:
    """Passing a bare 32-byte key instead of Sequence[bytes] raises CryptoBridgeError."""
    _, pk_a = crypto.generate_keypair()
    with pytest.raises(CryptoBridgeError) as exc:
        crypto.hash_unsigned_transaction(_unsigned_json(), pk_a, pk_a)  # pyright: ignore[reportArgumentType]
    assert exc.value.context == "hash_unsigned_transaction"


def test_add_transaction_signer_rejects_uneven_authorizer_chunks(crypto: CryptoProvider) -> None:
    """add_transaction_signer must validate per-element 32-byte authorizer keys."""
    sk_a, pk_a = crypto.generate_keypair()
    _, pk_b = crypto.generate_keypair()
    uneven = [pk_a[:30], pk_a[30:] + pk_b]
    with pytest.raises(CryptoBridgeError) as exc:
        crypto.add_transaction_signer(_unsigned_json(), sk_a, pk_a, uneven)
    assert exc.value.context == "add_transaction_signer"


class _FakeMemory:
    def __init__(self, payload: bytes, *, fail_write: bool = False) -> None:
        self._payload = payload
        self._fail_write = fail_write

    def read(self, _store: object, start: int, stop: int) -> bytes:
        return self._payload[start:stop]

    def write(self, _store: object, _data: bytes, _ptr: int) -> None:
        if self._fail_write:
            msg = "simulated WASM write failure"
            raise RuntimeError(msg)


def _fake_malloc(_store: object, _length: int, _align: int) -> int:
    return 64


def _passthrough_table(table: object) -> object:
    return table


class _FakeBridge:
    def __init__(self, payload: bytes, *, fail_write: bool = False) -> None:
        self.store = object()
        self.memory = _FakeMemory(payload, fail_write=fail_write)
        self.freed: list[tuple[int, int, int]] = []
        self.deallocated_refs: list[int] = []
        self.exports: dict[str, Any] = {
            "__wbindgen_malloc": _fake_malloc,
            "__wbindgen_free": self._free,
            "__externref_table_dealloc": self._dealloc,
        }

    def _free(self, _store: object, ptr: int, length: int, align: int) -> None:
        self.freed.append((ptr, length, align))

    def _dealloc(self, _store: object, idx: int) -> None:
        self.deallocated_refs.append(idx)


def test_take_owned_str_frees_wasm_allocation_on_invalid_utf8() -> None:
    """Invalid UTF-8 returned by WASM must still free the linear-memory buffer."""
    fake = _FakeBridge(b"\xff\xfe\xfd")
    with pytest.raises(UnicodeDecodeError):
        _abi.take_owned_str(fake, 0, 3)  # pyright: ignore[reportArgumentType]
    assert fake.freed == [(0, 3, 1)]


def test_alloc_bytes_frees_wasm_allocation_when_write_fails() -> None:
    """If writing into a fresh malloc fails, the allocated buffer must be freed."""
    fake = _FakeBridge(b"", fail_write=True)
    with pytest.raises(RuntimeError, match="simulated WASM write failure"):
        _abi.alloc_bytes(fake, b"abcd")  # pyright: ignore[reportArgumentType]
    assert fake.freed == [(64, 4, 1)]


def test_take_externref_deallocates_slot_when_table_get_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Externref table slots must be deallocated even if table.get raises."""

    class _FailingTable:
        def get(self, _store: object, _idx: int) -> object:
            msg = "table read failed"
            raise RuntimeError(msg)

    fake = _FakeBridge(b"")
    fake.exports["__wbindgen_externrefs"] = _FailingTable()
    monkeypatch.setattr(_abi, "_as_table", _passthrough_table)
    assert isinstance(wasmtime.Val.i32(1), wasmtime.Val)
    with pytest.raises(RuntimeError, match="table read failed"):
        _abi.take_externref(fake, 7)  # pyright: ignore[reportArgumentType]
    assert fake.deallocated_refs == [7]
    assert isinstance(Bridge, type)
