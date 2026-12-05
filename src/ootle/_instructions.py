"""``Arg`` discriminated union plus the ``args()`` and ``workspace()`` lifters.

These helpers are pure data transformations consumed by the M4-M6
builders. ``args(...)`` lifts loose Python values into typed ``Arg``
instances per the table in ``08-templates.md``; ``workspace(label)`` is
the sugar for a workspace reference.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, override

from ootle._types.amount import Amount
from ootle.errors import InvalidArgumentError

if TYPE_CHECKING:
    from ootle._types.address import (
        ComponentAddress,
        ResourceAddress,
        TemplateAddress,
    )

LiteralValue = int | str | bytes | bool | Amount


class Arg:
    """Namespace for the argument variants.

    The members are nested frozen-slots dataclasses; deconstruct via
    ``match`` on instances of :class:`Arg.Literal`, :class:`Arg.NamedArg`,
    :class:`Arg.Address`, or :class:`Arg.Metadata`.
    """

    @dataclass(frozen=True, slots=True)
    class Literal:
        """A literal argument value (number, string, bytes, bool, Amount)."""

        value: LiteralValue

    @dataclass(frozen=True, slots=True)
    class NamedArg:
        """A reference to a previously named workspace bucket."""

        label: str

    @dataclass(frozen=True, slots=True)
    class Address:
        """A reference to a component / resource / template address."""

        addr: ComponentAddress | ResourceAddress | TemplateAddress

    @dataclass(frozen=True, slots=True)
    class Metadata:
        """A ``BTreeMap<String, String>`` metadata literal (CBOR tag 129).

        Templates that take a ``Metadata`` parameter (e.g. resource builders,
        ``stable_coin::instantiate``) expect this tagged-map encoding.
        """

        entries: Mapping[str, str]

        def __post_init__(self) -> None:
            raw_entries = _obj(self.entries)
            if not isinstance(raw_entries, Mapping):
                msg = f"Metadata entries must be a mapping, got {type(raw_entries).__name__}"
                raise InvalidArgumentError(msg)
            copied: dict[str, str] = {}
            for k, v in self.entries.items():
                rk, rv = _obj(k), _obj(v)
                if not isinstance(rk, str) or not isinstance(rv, str):
                    msg = (
                        "Metadata keys and values must be str, got "
                        f"({type(rk).__name__}: {type(rv).__name__})"
                    )
                    raise InvalidArgumentError(msg)
                copied[rk] = rv
            object.__setattr__(self, "entries", MappingProxyType(copied))

        @override
        def __hash__(self) -> int:
            return hash(frozenset(self.entries.items()))


ArgVariant = Arg.Literal | Arg.NamedArg | Arg.Address | Arg.Metadata


def _obj(value: object) -> object:
    return value


def args(*items: Any) -> list[ArgVariant]:
    """Lift a mix of loose Python values into a list of :class:`Arg`."""
    return [_lift_one(item) for item in items]


def workspace(label: str) -> ArgVariant:
    """Sugar for :class:`Arg.NamedArg` references."""
    raw_label = _obj(label)
    if not isinstance(raw_label, str):
        msg = f"workspace label must be a str, got {type(raw_label).__name__}"
        raise InvalidArgumentError(msg)
    return Arg.NamedArg(label=raw_label)


def metadata(entries: Mapping[str, str] | None = None, /, **kwargs: str) -> ArgVariant:
    """Build an :class:`Arg.Metadata` literal from a mapping or kwargs."""
    merged: dict[str, str] = {}
    if entries is not None:
        raw_entries = _obj(entries)
        if not isinstance(raw_entries, Mapping):
            msg = f"metadata entries must be a mapping, got {type(raw_entries).__name__}"
            raise InvalidArgumentError(msg)
        merged.update(entries)
    merged.update(kwargs)
    return Arg.Metadata(entries=merged)


def _lift_one(value: Any) -> ArgVariant:
    if isinstance(value, Arg.Literal | Arg.NamedArg | Arg.Address | Arg.Metadata):
        return value
    if isinstance(value, bool):
        return Arg.Literal(value=value)
    if isinstance(value, Amount):
        return Arg.Literal(value=value)
    if isinstance(value, int):
        return Arg.Literal(value=value)
    if isinstance(value, str):
        return Arg.Literal(value=value)
    if isinstance(value, bytes):
        return Arg.Literal(value=value)
    msg = f"args() cannot lift value of type {type(value).__name__!r}: {value!r}"
    raise InvalidArgumentError(msg)
