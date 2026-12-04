"""Independent short-record source model and acceptance oracle.

The model is the single source of truth for the regression suite. XML renderers
and both ingestion entries are validated against the records produced here,
never against each other's output.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

NS_ALPHA = "urn:example:ingest:alpha"
NS_BETA = "urn:example:ingest:beta"

CODE_LOCAL = "code"
EXTRA_LOCAL = "note"
ID_LOCAL = "id"
BODY_LOCAL = "body"
EM_LOCAL = "em"

# Clark-notation names, which is how ElementTree exposes namespaced tags.
ALPHA_CODE = "{%s}%s" % (NS_ALPHA, CODE_LOCAL)
BETA_CODE = "{%s}%s" % (NS_BETA, CODE_LOCAL)
ALPHA_NOTE = "{%s}%s" % (NS_ALPHA, EXTRA_LOCAL)
BETA_NOTE = "{%s}%s" % (NS_BETA, EXTRA_LOCAL)
BODY_TAG = "{%s}%s" % (NS_ALPHA, BODY_LOCAL)
ID_TAG = "{%s}%s" % (NS_ALPHA, ID_LOCAL)
EM_TAG = "{%s}%s" % (NS_ALPHA, EM_LOCAL)
RECORD_TAG = "{%s}record" % NS_ALPHA

WORDS = (
    "alpha",
    "bravo",
    "charlie",
    "delta",
    "echo",
    "foxtrot",
    "golf",
    "hotel",
)

# Blank cells carry business meaning and must survive ingestion verbatim.
WHITESPACE_VARIANTS = (
    " leading space",
    "trailing space ",
    "double  internal  space",
    "tab\tinside",
    "  padded  ",
)


@dataclass(frozen=True)
class BodyNode:
    """One inline child plus the tail text following it.

    A body always contains at least one node, so its text spans at least one
    child's tail. The tail may hold business-meaningful leading/trailing
    whitespace.
    """

    child: str
    tail: str


@dataclass(frozen=True)
class RecordModel:
    record_id: str
    alpha_code: str
    beta_code: str
    alpha_note: str
    beta_note: str
    body_leading: str
    body: Tuple[BodyNode, ...]

    def body_text(self) -> str:
        parts: List[str] = [self.body_leading]
        for node in self.body:
            parts.append(node.child)
            parts.append(node.tail)
        return "".join(parts)


@dataclass(frozen=True)
class IndexRecord:
    """The field contract handed to the index by either ingestion entry."""

    record_id: str
    fields: Dict[str, str] = field(default_factory=dict)


def build_record(rng: random.Random, ordinal: int) -> RecordModel:
    record_id = "R%03d" % (ordinal + 1)
    alpha_code, beta_code = _distinct_codes(rng)
    alpha_note = rng.choice(WHITESPACE_VARIANTS)
    beta_note = rng.choice(WHITESPACE_VARIANTS)
    body_leading, body = _build_body(rng)
    return RecordModel(
        record_id=record_id,
        alpha_code=alpha_code,
        beta_code=beta_code,
        alpha_note=alpha_note,
        beta_note=beta_note,
        body_leading=body_leading,
        body=body,
    )


def generate_corpus(seed: int, size: int = 6) -> Tuple[RecordModel, ...]:
    rng = random.Random(seed)
    return tuple(build_record(rng, index) for index in range(size))


def expected_index(records: Tuple[RecordModel, ...]) -> List[IndexRecord]:
    """Acceptance oracle derived solely from the source model."""
    expected: List[IndexRecord] = []
    for record in records:
        expected.append(
            IndexRecord(
                record_id=record.record_id,
                fields={
                    ID_TAG: record.record_id,
                    ALPHA_CODE: record.alpha_code,
                    BETA_CODE: record.beta_code,
                    ALPHA_NOTE: record.alpha_note,
                    BETA_NOTE: record.beta_note,
                    BODY_TAG: record.body_text(),
                },
            )
        )
    return expected


def _distinct_codes(rng: random.Random) -> Tuple[str, str]:
    alpha = "A-%s-%02d" % (rng.choice(WORDS), rng.randrange(100))
    beta = "B-%s-%02d" % (rng.choice(WORDS), rng.randrange(100))
    while beta == alpha:
        beta = "B-%s-%02d" % (rng.choice(WORDS), rng.randrange(100))
    return alpha, beta


def _build_body(rng: random.Random) -> Tuple[str, Tuple[BodyNode, ...]]:
    # Business-meaningful leading whitespace inside the body text.
    leading = " " + " ".join(rng.choice(WORDS) for _ in range(rng.randint(2, 4)))
    count = rng.randint(1, 3)
    nodes: List[BodyNode] = []
    for index in range(count):
        child = rng.choice(WORDS)
        tail_parts: List[str] = [" ", rng.choice(WORDS)]
        if index == count - 1:
            # Meaningful trailing whitespace after the final inline child.
            tail_parts.append(" ")
        nodes.append(BodyNode(child=child, tail=" ".join(tail_parts)))
    return leading, tuple(nodes)
