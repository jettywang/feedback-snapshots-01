"""Deterministic total-order encoding for leaderboard rows.

A plain Redis sorted set orders equal scores lexicographically by member name.
That order is an implementation detail of the individual server: it changes
when the data is rebuilt on another Redis (re-insertion order, different
encoding, re-adding a removed member), which is exactly why tied members swap
positions during a migration.

We remove the ambiguity by making *every* member name itself a fixed-width,
lexicographically sortable key that encodes the full ranking:

    ``<rank-score>:<join-seq>:<member-id>``

* ``rank-score`` is the score rendered so that higher numeric score sorts first
  under plain byte ordering, with fixed width so lexicographic and numeric order
  coincide.
* ``join-seq`` is a monotonically increasing, never-reused sequence assigned
  when the member first appears in a generation. It is the deterministic
  tie-breaker: among equal scores the earlier joiner stays first forever, on
  both Redis stores. Deleting and re-adding a member allocates a fresh
  sequence, so a returning member naturally lands after its old peers instead
  of resurrecting a stale position.
* ``member-id`` is the application identifier, carried only so the row can be
  decoded back to the member; ordering never depends on it.

Because the encoded key already sorts in the desired order, reads use
lexicographic range commands (``ZRANGEBYLEX``) and scores become pure payload,
which keeps key-set pagination stable while scores are being incremented.
"""

from __future__ import annotations

# Scores are integer points in this service. Width is chosen for the realistic
# leaderboard range and validated on write; fixed width is what makes the
# lexicographic and numeric orders identical.
_SCORE_WIDTH = 15
# After offsetting, every shifted value is a non-negative W-digit integer in
# [0, 10**W - 1], so the 9's-complement output is always exactly W digits.
_SCORE_OFFSET = 10 ** (_SCORE_WIDTH - 1)
_SCORE_MIN = -_SCORE_OFFSET
_SCORE_MAX = (10**_SCORE_WIDTH - 1) - _SCORE_OFFSET
_SEQ_WIDTH = 15
_SEQ_MAX = 10**_SEQ_WIDTH - 1
_SEP = ":"


def _check_score(score: int) -> None:
    if not isinstance(score, int) or isinstance(score, bool):
        raise TypeError("score must be an integer")
    if not _SCORE_MIN <= score <= _SCORE_MAX:
        raise ValueError(f"score {score} outside supported range")


def encode_rank_score(score: int) -> str:
    """Render ``score`` so larger values sort first lexicographically.

    The score is offset into a fixed-width non-negative integer and every digit
    is complemented against ``9``. Flipping each digit also flips the leading
    digit, so an ascending lexicographic scan is exactly a descending numeric
    scan, and the output stays purely numeric (no sign byte to break ordering).
    """
    _check_score(score)
    shifted = score + _SCORE_OFFSET
    rendered = "".join(
        str(9 - int(digit)) for digit in f"{shifted:0{_SCORE_WIDTH}d}"
    )
    if len(rendered) != _SCORE_WIDTH:  # defensive: guards the range invariant
        raise ValueError("rank score encoding width invariant violated")
    return rendered


def decode_rank_score(rank_score: str) -> int:
    """Inverse of :func:`encode_rank_score`."""
    shifted = int("".join(str(9 - int(digit)) for digit in rank_score))
    return shifted - _SCORE_OFFSET


def encode_join_seq(join_seq: int) -> str:
    """Render a join sequence as a fixed-width ascending decimal field."""
    if not isinstance(join_seq, int) or isinstance(join_seq, bool):
        raise TypeError("join_seq must be an integer")
    if not 0 <= join_seq <= _SEQ_MAX:
        raise ValueError(f"join_seq {join_seq} outside width {_SEQ_WIDTH}")
    return f"{join_seq:0{_SEQ_WIDTH}d}"


def encode_member(member_id: str, score: int, join_seq: int) -> str:
    """Build the deterministic ZSET member name for one row."""
    if _SEP in member_id:
        raise ValueError(f"member_id must not contain {_SEP!r}")
    return _SEP.join(
        (encode_rank_score(score), encode_join_seq(join_seq), member_id)
    )


def decode_member(member: str) -> tuple[str, int, int]:
    """Split an encoded member back into ``(member_id, score, join_seq)``."""
    rank_score, seq_text, member_id = member.split(_SEP, 2)
    return member_id, decode_rank_score(rank_score), int(seq_text)


# Fixed-width layout lets the read hot path slice instead of split/parse.
_SCORE_SLICE = slice(0, _SCORE_WIDTH)
_SEQ_START = _SCORE_WIDTH + 1
_SEQ_SLICE = slice(_SEQ_START, _SEQ_START + _SEQ_WIDTH)
_MEMBER_START = _SEQ_START + _SEQ_WIDTH + 1
# 9's-complement lookup table avoids a Python loop per digit on the hot path.
_DIGIT_COMPLEMENT = str.maketrans("0123456789", "9876543210")


def decode_member_fast(member: str) -> tuple[str, int, int]:
    """Decode a row using fixed field offsets and a translate-table complement.

    Equivalent to :func:`decode_member` but allocation-light for pagination,
    which decodes a full page on every request.
    """
    rank_score = member[_SCORE_SLICE]
    shifted = int(rank_score.translate(_DIGIT_COMPLEMENT))
    score = shifted - _SCORE_OFFSET
    join_seq = int(member[_SEQ_SLICE])
    member_id = member[_MEMBER_START:]
    return member_id, score, join_seq
