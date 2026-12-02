"""Scanner adapter registry. Reference adapters are registered when this package is imported."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcpeval.clients import Adapter

_FACTORIES: dict[str, tuple[Callable[[], Adapter], str]] = {}


def register(scanner_id: str, factory: Callable[[], Adapter], kind: str = "third_party") -> None:
    if scanner_id in _FACTORIES:
        raise ValueError(f"scanner {scanner_id!r} is already registered")
    _FACTORIES[scanner_id] = (factory, kind)


def unregister(scanner_id: str) -> None:
    if scanner_id not in _FACTORIES:
        raise KeyError(scanner_id)
    del _FACTORIES[scanner_id]


def get(scanner_id: str) -> Adapter:
    try:
        factory, _ = _FACTORIES[scanner_id]
    except KeyError:
        raise KeyError(f"unknown scanner {scanner_id!r}; known: {sorted(_FACTORIES)}") from None
    return factory()


def list_scanners() -> list[dict[str, Any]]:
    out = []
    for scanner_id, (factory, kind) in sorted(_FACTORIES.items()):
        info = dict(factory().describe())
        info["id"] = scanner_id
        info["kind"] = kind
        out.append(info)
    return out


# Imported last: each adapter module registers itself through the functions above.
from mcpeval.adapters import cisco as _cisco  # noqa: E402
from mcpeval.adapters import reference as _reference  # noqa: E402

_reference.register_all()
_cisco.register()
