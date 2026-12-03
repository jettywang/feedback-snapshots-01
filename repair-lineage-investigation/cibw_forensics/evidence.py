"""Evidence primitives: content digests, JSONL ledgers, file inventories."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA_CALL = "cibw-forensics/repair-call/v1"
SCHEMA_MOVE = "cibw-forensics/final-move/v1"
SCHEMA_STAGE = "cibw-forensics/stage-event/v1"
SCHEMA_MANIFEST = "cibw-forensics/run-manifest/v1"


def now_iso() -> str:
    """UTC timestamp with a trailing Z, stable in shape across runs."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def digest_ref(path: Path, *, root: Path | None = None) -> dict[str, Any]:
    """Return a content-addressed reference for a file."""
    path = Path(path)
    ref: dict[str, Any] = {
        "path": str(path.resolve()),
        "basename": path.name,
        "sha256": sha256_file(path),
        "size": path.stat().st_size,
    }
    if root is not None:
        try:
            ref["rel"] = path.resolve().relative_to(Path(root).resolve()).as_posix()
        except ValueError:
            ref["rel"] = None
    return ref


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=False) + "\n")
        handle.flush()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:  # pragma: no cover - defensive
                raise ValueError(f"{path}:{line_number}: invalid JSONL: {exc}") from exc
    return records


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def inventory(root: Path, *, suffixes: Iterable[str] | None = None) -> list[dict[str, Any]]:
    """List every file under root with archive-relative path and digest."""
    root = Path(root)
    wanted = set(suffixes) if suffixes is not None else None
    entries: list[dict[str, Any]] = []
    if not root.exists():
        return entries
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if wanted is not None and path.suffix not in wanted:
            continue
        rel = path.relative_to(root).as_posix()
        entries.append(
            {
                "rel": rel,
                "basename": path.name,
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
            }
        )
    return entries
