"""Vocabulary store: the *recognition* evidence of the gate.

A vocabulary is a versioned set of license/exexception symbols loaded into a
real ``license_expression.Licensing``. The gate uses it only to answer
"does the word list recognize every identifier in this expression?". It never
decides authorization.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from license_expression import LicenseSymbol, Licensing

from release_gate.model import VocabEntry, Vocabulary


class VocabularyError(ValueError):
    """Raised when a vocabulary cannot be loaded or updated."""


def fingerprint_entries(entries: Iterable[VocabEntry]) -> str:
    """Stable content fingerprint of the symbol set (roles and aliases included)."""
    payload = [
        {
            "key": entry.key,
            "aliases": sorted(entry.aliases),
            "is_exception": bool(entry.is_exception),
            "is_deprecated": bool(entry.is_deprecated),
        }
        for entry in entries
    ]
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    import hashlib

    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _entry_from_dict(data: dict[str, Any]) -> VocabEntry:
    return VocabEntry(
        key=str(data["key"]),
        aliases=tuple(data.get("aliases", []) or []),
        is_exception=bool(data.get("is_exception", False)),
        is_deprecated=bool(data.get("is_deprecated", False)),
        note=data.get("note"),
    )


def load_vocabulary(path: str | Path) -> Vocabulary:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = [_entry_from_dict(item) for item in data.get("entries", [])]
    vocab = Vocabulary(
        vocab_id=data["vocab_id"],
        version=str(data["version"]),
        entries=entries,
        source_path=str(path),
        parent_fingerprint=data.get("parent_fingerprint"),
        released_at=data.get("released_at"),
    )
    # The on-disk fingerprint is informational; recompute so a tampered or
    # hand-edited file is detected by comparisons against the live value.
    return vocab


def save_vocabulary(vocab: Vocabulary, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(vocab.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def build_licensing(vocab: Vocabulary) -> Licensing:
    """Build the real license-expression parser bound to this vocabulary."""
    symbols = [
        LicenseSymbol(
            key=entry.key,
            aliases=tuple(entry.aliases),
            is_deprecated=entry.is_deprecated,
            is_exception=entry.is_exception,
        )
        for entry in vocab.entries
    ]
    return Licensing(symbols)


def bump_minor(version: str) -> str:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version.strip())
    if not match:
        raise VocabularyError(f"Cannot bump minor version from {version!r}")
    major, minor, patch = (int(part) for part in match.groups())
    return f"{major}.{minor + 1}.{patch}"


def register_entry(
    vocab: Vocabulary,
    entry: VocabEntry,
    *,
    new_version: str | None = None,
) -> Vocabulary:
    """Return a new vocabulary with ``entry`` registered and a bumped version.

    Registration is an explicit vocabulary change: the content fingerprint
    changes and the previous fingerprint is recorded as parent.
    """
    if entry.key in vocab.entry_keys():
        raise VocabularyError(f"Entry {entry.key!r} already registered in {vocab.vocab_id}")
    for existing in vocab.entries:
        if entry.key.lower() == existing.key.lower():
            raise VocabularyError(
                f"Entry {entry.key!r} conflicts case-insensitively with {existing.key!r}"
            )
    parent = vocab.fingerprint
    updated = Vocabulary(
        vocab_id=vocab.vocab_id,
        version=new_version or bump_minor(vocab.version),
        entries=[*vocab.entries, entry],
        source_path=vocab.source_path,
        parent_fingerprint=parent,
        released_at=vocab.released_at,
    )
    return updated
