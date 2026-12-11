from __future__ import annotations

from collections.abc import ItemsView, Iterator, KeysView, Mapping, ValuesView
from collections.abc import Mapping as MappingType
from typing import Any


class WorkerState(Mapping):
    RESTRICTED = (
        "health",
        "pid",
        "requests",
        "restart_at",
        "server",
        "start_at",
        "starts",
        "state",
        "draining",
        "removed",
    )

    def __init__(self, state: dict[str, Any], current: str) -> None:
        self._name = current
        self._state = state

    def __getitem__(self, key: str) -> Any:
        return self._state[self._name][key]

    def __setitem__(self, key: str, value: Any) -> None:
        if key in self.RESTRICTED:
            self._write_error([key])
        self._write({key: value})

    def __delitem__(self, key: str) -> None:
        if key in self.RESTRICTED:
            self._write_error([key])
        current = self._state[self._name]
        self._state[self._name] = {
            k: v for k, v in current.items() if k != key
        }

    def __iter__(self) -> Iterator[Any]:
        return iter(self._state[self._name])

    def __len__(self) -> int:
        return len(self._state[self._name])

    def __repr__(self) -> str:
        return repr(self._state[self._name])

    def __eq__(self, other: object) -> bool:
        return self._state[self._name] == other

    def keys(self) -> KeysView[str]:
        return self._state[self._name].keys()

    def values(self) -> ValuesView[Any]:
        return self._state[self._name].values()

    def items(self) -> ItemsView[str, Any]:
        return self._state[self._name].items()

    def update(self, mapping: MappingType[str, Any]) -> None:
        if any(k in self.RESTRICTED for k in mapping.keys()):
            self._write_error(
                [k for k in mapping.keys() if k in self.RESTRICTED]
            )
        self._write(dict(mapping))

    def pop(self) -> None:
        raise NotImplementedError

    def full(self) -> dict[str, Any]:
        return dict(self._state)

    def set_state(self, state: str) -> None:
        """Update the lifecycle state, respecting stale writer guards."""
        self._write({"state": state})

    def set_serving(self, serving: bool) -> None:
        """Update the serving flag, respecting stale writer guards."""
        current = self._state.get(self._name) or {}
        if current.get("draining") or current.get("removed"):
            serving = False
        self._write({"serving": serving})

    def remove(self) -> None:
        """Remove this worker's state unless it is already draining/retired."""
        current = self._state.get(self._name) or {}
        if current.get("draining") or current.get("removed"):
            return
        self._state.pop(self._name, None)

    def _write(self, mapping: MappingType[str, Any]) -> None:
        current = self._state.get(self._name) or {}
        if current.get("draining") or current.get("removed"):
            # A worker that is draining or already retired can still have
            # in-flight callbacks (ACK, serving, exit). Those writes must not
            # resurrect capacity that the manager has already withdrawn.
            return
        self._state[self._name] = {
            **current,
            **mapping,
        }

    def _write_error(self, keys: list[str]) -> None:
        raise LookupError(
            f"Cannot set restricted key{'s' if len(keys) > 1 else ''} on "
            f"WorkerState: {', '.join(keys)}"
        )
