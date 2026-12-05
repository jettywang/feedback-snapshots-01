"""Block slicing, identity fingerprints and reference label extraction.

A *block* here is one top-level block token group produced by the block
parser (a paragraph, a heading, a whole list including its nested items, a
fence, a reference definition, ...).  Blocks are the unit of reuse for
incremental updates: everything inside one block is reparsed together, while
unaffected blocks keep their stable identifier.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from markdown_it.token import Token

# Collapsed reference label, mirroring the normalisation markdown-it applies
# when it stores ``env["references"]`` (upper case, whitespace folded).
_LABEL_RE = re.compile(r"\[(?:[^[\]]|\[[^\]]*\])*\]\s*\[([^\][]*)\]")
_SHORTCUT_RE = re.compile(r"\[([^\][]+)\](?!\s*\[)")


def top_level_groups(tokens: list[Token]) -> list[list[Token]]:
    """Split a flat token stream into top-level open/.../close groups.

    Tokens with ``level == 0`` delimit the groups.  Self-closing or hidden
    tokens (nesting ``0``) at the top level form singleton groups.
    """
    groups: list[list[Token]] = []
    current: list[Token] = []
    depth = 0
    for token in tokens:
        if token.level == 0 and depth == 0 and current and token.nesting == 0:
            groups.append(current)
            current = []
            groups.append([token])
            continue
        current.append(token)
        depth += token.nesting
        if depth == 0:
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


def group_map(group: list[Token]) -> tuple[int, int]:
    """Return the half-open source line span covered by a block group."""
    maps = [t.map for t in group if t.map is not None]
    if not maps:
        raise ValueError("block group contains no token with a source map")
    return maps[0][0], max(end for _, end in maps)


def source_signature(opener_type: str, text: str) -> tuple[str, str]:
    """Signature variant computed from source text rather than token maps."""
    return opener_type, text


def extract_ref_labels(inline_content: str) -> frozenset[str]:
    """Return the normalised reference labels an inline block depends on.

    Covers full (``[t][lab]``), collapsed (``[lab][]``) and shortcut
    (``[lab]``) reference link/image forms.
    """
    labels: set[str] = set()
    for match in _LABEL_RE.finditer(inline_content):
        label = match.group(1).strip()
        if label:
            labels.add(label.upper())
        else:
            inner = match.group(0)
            head = inner.find("[")
            tail = inner.find("]")
            labels.add(inner[head + 1 : tail].strip().upper())
    for match in _SHORTCUT_RE.finditer(inline_content):
        labels.add(match.group(1).strip().upper())
    return frozenset(labels)


@dataclass(frozen=True)
class BlockSlice:
    """A top-level block located in a source document."""

    start_line: int
    end_line: int
    opener_type: str
    text: str

    @property
    def signature(self) -> tuple[str, str]:
        return source_signature(self.opener_type, self.text)
