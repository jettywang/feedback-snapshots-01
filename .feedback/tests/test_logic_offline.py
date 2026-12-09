"""Offline logic checks that need no Redis: codec and cursor invariants."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaderboard import encoding  # noqa: E402
from leaderboard.scripts import REMOVE, SET_SCORE, UPSERT  # noqa: E402
from leaderboard.tokens import Cursor, decode_cursor, encode_cursor  # noqa: E402


def test_rank_score_ordering_and_roundtrip():
    scores = [
        encoding._SCORE_MIN, -99999999999999, -5, 0, 9, 10, 100,
        encoding._SCORE_MAX,
    ]
    encoded = [(s, encoding.encode_rank_score(s)) for s in scores]
    # Ascending lexicographic order of the encoded form must equal descending
    # numeric order of the source scores.
    ordered = [s for s, _ in sorted(encoded, key=lambda pair: pair[1])]
    assert ordered == sorted(scores, reverse=True)
    for score, text in encoded:
        assert len(text) == encoding._SCORE_WIDTH
        assert encoding.decode_rank_score(text) == score


def test_member_codec_fast_path_matches():
    for score in (-7, 0, 42, 123456, encoding._SCORE_MAX):
        for join_seq in (0, 1, 77, encoding._SEQ_MAX):
            member = encoding.encode_member("user42", score, join_seq)
            assert encoding.decode_member(member) == encoding.decode_member_fast(
                member
            )


def test_tied_scores_break_on_join_sequence():
    rows = [("a", 10, 1), ("b", 10, 0), ("c", 10, 2), ("d", 9, 3)]
    keys = {m: encoding.encode_member(m, s, seq) for m, s, seq in rows}
    ordered = [encoding.decode_member(keys[m])[0] for m in sorted(keys, key=keys.get)]
    assert ordered == ["b", "a", "c", "d"]


def test_cursor_roundtrip_tamper_and_expiry():
    secret = b"offline-secret-00000000000000000"
    cursor = Cursor(generation=2, last_member="enc:row", issued_at=int(time.time()),
                    ttl_seconds=60, epoch=3)
    token = encode_cursor(cursor, secret)
    assert decode_cursor(token, secret) == cursor
    try:
        decode_cursor(token[:-2] + "AA", secret)
    except ValueError:
        pass
    else:
        raise AssertionError("tampered token accepted")
    stale = Cursor(1, "enc", int(time.time()) - 120, 60)
    assert stale.is_expired()


def test_lua_scripts_assembled_with_seven_keys():
    for script in (UPSERT, SET_SCORE, REMOVE):
        assert "KEYS[7]" in script
    assert "encode_rank_score" in UPSERT
    assert "encode_rank_score" in SET_SCORE


if __name__ == "__main__":
    test_rank_score_ordering_and_roundtrip()
    test_member_codec_fast_path_matches()
    test_tied_scores_break_on_join_sequence()
    test_cursor_roundtrip_tamper_and_expiry()
    test_lua_scripts_assembled_with_seven_keys()
    print("offline logic OK")
