"""Process-wide gateway state shared by Litestar handlers."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from archive_gateway.backend import ArchiveBackend
from archive_gateway.manifest import MemberEntry, load_manifest
from archive_gateway.router import ArchiveRouter


@dataclass
class GatewayState:
    router: ArchiveRouter
    manifest: dict[str, MemberEntry]
    data_dir: Path
    history: list[dict[str, object]] = field(default_factory=list)

    def record_switch(self, *, old_mode: str, new_mode: str, generation: int) -> None:
        # Bounded history so repeated switches cannot grow RSS without limit.
        self.history.append(
            {"old": old_mode, "new": new_mode, "generation": generation}
        )
        del self.history[:-64]

    @property
    def backends(self) -> dict[str, ArchiveBackend]:
        return self.router.backends


def build_state(
    data_dir: str | Path,
    *,
    large_quota: int = 4,
    small_quota: int = 16,
    acquire_timeout: float = 5.0,
) -> GatewayState:
    data_dir = Path(data_dir)
    manifest = load_manifest(data_dir / "manifest.json")
    backend_a = ArchiveBackend(
        name="a",
        path=str(data_dir / "archive-a.tar"),
        large_quota=large_quota,
        small_quota=small_quota,
        acquire_timeout=acquire_timeout,
    )
    backend_b = ArchiveBackend(
        name="b",
        path=str(data_dir / "archive-b.tar"),
        large_quota=large_quota,
        small_quota=small_quota,
        acquire_timeout=acquire_timeout,
    )
    return GatewayState(
        router=ArchiveRouter(backend_a, backend_b),
        manifest=manifest,
        data_dir=data_dir,
    )
