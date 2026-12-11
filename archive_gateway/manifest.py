"""Content manifests describing archive members and their digests."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class MemberEntry:
    name: str
    size: int
    sha256: str


def build_manifest_for_tar(path: str | Path) -> dict[str, MemberEntry]:
    """Read every regular member of a tar and index name -> digest."""
    entries: dict[str, MemberEntry] = {}
    with tarfile.open(path, mode="r:") as tar:
        for info in tar.getmembers():
            if not info.isfile():
                continue
            extractor = tar.extractfile(info)
            assert extractor is not None
            digest = hashlib.sha256()
            while True:
                chunk = extractor.read(64 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            entries[info.name] = MemberEntry(
                name=info.name, size=info.size, sha256=digest.hexdigest()
            )
    return entries


def write_manifest(entries: dict[str, MemberEntry], path: str | Path) -> None:
    payload = {
        name: {"size": entry.size, "sha256": entry.sha256}
        for name, entry in sorted(entries.items())
    }
    Path(path).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def load_manifest(path: str | Path) -> dict[str, MemberEntry]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return {
        name: MemberEntry(name=name, size=item["size"], sha256=item["sha256"])
        for name, item in payload.items()
    }


def make_tar(path: str | Path, files: dict[str, bytes]) -> dict[str, MemberEntry]:
    """Create a tar archive from in-memory files and return its manifest."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    entries: dict[str, MemberEntry] = {}
    with tarfile.open(path, mode="w:") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            entries[name] = MemberEntry(
                name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest()
            )
    return entries
