"""The consumption resource that the control task applies for.

``ConsumptionResource`` stands in for a real consumption slot (a queue
worker, a leased connection, a partition handle, ...).  It tracks how many
times it was closed and which generation/actor closed it, so the acceptance
matrix can verify the cleanup-ownership rules.

The close bookkeeping is performed synchronously and the close guard is set
before any suspension point, which makes ``aclose()`` idempotent even when
cancellation lands while cleanup is running.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

import anyio

from .journal import Journal

if TYPE_CHECKING:
    from .launch import Generation


@dataclass(slots=True)
class ConsumptionResource:
    """A generation-bound consumption resource with close accounting."""

    resource_id: str
    epoch: int
    journal: Journal
    close_count: int = 0
    closed: bool = False
    closed_by: str | None = None
    _close_started: bool = False

    async def aclose(self, *, closer: str, case: str = "") -> bool:
        """Close the resource exactly once.

        Returns ``True`` when this call performed the close and ``False`` when
        a previous call already closed (or started closing) the resource.
        """
        if self._close_started:
            self.journal.add(
                "resource_close_duplicate",
                case=case,
                epoch=self.epoch,
                resource_id=self.resource_id,
                actor=closer,
                detail=f"close already performed by {self.closed_by!r}",
            )
            return False

        self._close_started = True
        self.close_count += 1
        self.closed = True
        self.closed_by = closer
        self.journal.add(
            "resource_close_done",
            case=case,
            epoch=self.epoch,
            resource_id=self.resource_id,
            actor=closer,
            detail="resource closed exactly once",
        )
        return True


class ResourceBroker:
    """Applies for and owns the registry of consumption resources."""

    def __init__(self, journal: Journal) -> None:
        self.journal = journal
        self._counter = 0
        self.resources: dict[str, ConsumptionResource] = {}

    async def acquire(
        self, generation: Generation, *, case: str = ""
    ) -> ConsumptionResource:
        """Apply for a new resource bound to ``generation``.

        The application step contains a checkpoint so that acquisition is a
        real asynchronous operation on both asyncio and Trio.
        """
        self._counter += 1
        resource_id = f"resource-e{generation.epoch}-{self._counter}"
        self.journal.add(
            "acquire_start",
            case=case,
            epoch=generation.epoch,
            resource_id=resource_id,
            actor="resource-broker",
        )
        resource = ConsumptionResource(resource_id, generation.epoch, self.journal)
        await anyio.sleep(0)
        self.resources[resource_id] = resource
        self.journal.add(
            "resource_acquired",
            case=case,
            epoch=generation.epoch,
            resource_id=resource_id,
            actor="resource-broker",
        )
        return resource
