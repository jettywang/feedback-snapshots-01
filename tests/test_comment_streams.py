import asyncio
import io

import pytest

from minidump.minidumpfile import MinidumpFile
from minidump.aminidumpfile import AMinidumpFile, AsyncFile
from minidump.streams.CommentStreamA import CommentStreamA, COMMENT_DECODE_ERROR
from minidump.streams.CommentStreamW import CommentStreamW

from minidump.constants import MINIDUMP_STREAM_TYPE
COMMENT_A = MINIDUMP_STREAM_TYPE.CommentStreamA.value
COMMENT_W = MINIDUMP_STREAM_TYPE.CommentStreamW.value


WIDE = lambda text: text.encode('utf-16-le')


def parse(data):
	return MinidumpFile.parse_bytes(data)


# --------------------------------------------------------------------------- #
# Missing vs empty vs corrupt must have distinct, visible outcomes
# --------------------------------------------------------------------------- #
def test_missing_comments_are_none(make_dump):
	path = make_dump([])
	mf = MinidumpFile.parse(str(path))
	assert mf.comment_a is None
	assert mf.comment_w is None
	assert mf.comments == []


def test_empty_comment_a_is_present_but_blank(make_dump):
	mf = parse((make_dump([(COMMENT_A, b'')])).read_bytes())
	assert mf.comment_a is not None
	assert mf.comment_a.data == ''
	assert mf.comment_a.raw == b''
	assert mf.comment_a.decode_error is None
	assert str(mf.comment_a) == 'CommentA: '


def test_empty_comment_w_is_present_but_blank(make_dump):
	mf = parse((make_dump([(COMMENT_W, b'')])).read_bytes())
	assert mf.comment_w is not None
	assert mf.comment_w.data == ''
	assert mf.comment_w.raw == b''
	assert mf.comment_w.decode_error is None


def test_truncated_wide_comment_is_marked_corrupt_not_blank(make_dump):
	# A single byte is only half of a UTF-16-LE code unit.
	mf = parse((make_dump([(COMMENT_W, b'A')])).read_bytes())
	cw = mf.comment_w
	assert cw is not None
	assert cw.data == COMMENT_DECODE_ERROR
	assert isinstance(cw.decode_error, UnicodeDecodeError)
	# Corrupt text must not look like an empty/missing comment.
	assert cw.data != ''
	assert str(cw) == 'CommentW: ' + COMMENT_DECODE_ERROR


def test_corrupt_ascii_comment_is_marked_corrupt(make_dump):
	mf = parse((make_dump([(COMMENT_A, b'\xff\xfe\xfd')])).read_bytes())
	assert mf.comment_a.data == COMMENT_DECODE_ERROR
	assert isinstance(mf.comment_a.decode_error, UnicodeDecodeError)


def test_three_states_are_distinct(make_dump):
	missing = parse((make_dump([])).read_bytes())
	empty = parse((make_dump([(COMMENT_A, b'')])).read_bytes())
	corrupt = parse((make_dump([(COMMENT_A, b'\xff')])).read_bytes())

	assert missing.comment_a is None
	assert empty.comment_a is not None and empty.comment_a.data == ''
	assert corrupt.comment_a is not None and corrupt.comment_a.data == COMMENT_DECODE_ERROR
	assert missing.comment_a != empty.comment_a
	assert empty.comment_a.data != corrupt.comment_a.data


# --------------------------------------------------------------------------- #
# Healthy comments round-trip, both encodings
# --------------------------------------------------------------------------- #
def test_healthy_comments_decode(make_dump):
	mf = parse((make_dump([
		(COMMENT_A, b'hello ascii'),
		(COMMENT_W, WIDE('hello wide')),
	])).read_bytes())
	assert mf.comment_a.data == 'hello ascii'
	assert mf.comment_w.data == 'hello wide'
	assert mf.comment_a.raw == b'hello ascii'
	assert mf.comment_w.raw == WIDE('hello wide')


def test_unicode_wide_content_roundtrips(make_dump):
	text = 'café 中文 \U0001f600'
	mf = parse((make_dump([(COMMENT_W, WIDE(text))])).read_bytes())
	assert mf.comment_w.data == text
	assert mf.comment_w.raw == WIDE(text)


# --------------------------------------------------------------------------- #
# Raw bytes must belong to the same record as the decoded text
# --------------------------------------------------------------------------- #
def test_truncated_record_does_not_absorb_neighbour_bytes(make_dump):
	payload = [
		(COMMENT_W, b'A'),                          # truncated, half a char
		(COMMENT_W, WIDE('NEIGHBOUR')),             # adjacent same-name record
	]
	blob = (make_dump(payload)).read_bytes()
	mf = parse(blob)

	assert len(mf.comments) == 2
	truncated, neighbour = mf.comments

	assert truncated.data == COMMENT_DECODE_ERROR
	assert truncated.raw == b'A'
	assert neighbour.data == 'NEIGHBOUR'
	assert neighbour.raw == WIDE('NEIGHBOUR')

	# Re-open the source and re-export the original bytes: ranges must stay bound
	# to each record's own Rva/DataSize.
	with open(next(iter(mf.comments)).location and make_dump(payload), 'rb') as fh:
		assert truncated.read_raw(fh) == b'A'
		assert neighbour.read_raw(fh) == WIDE('NEIGHBOUR')


def test_text_and_raw_share_one_location(make_dump):
	mf = parse((make_dump([(COMMENT_A, b'abcd')])).read_bytes())
	comment = mf.comment_a
	assert comment.location.DataSize == 4
	assert len(comment.raw) == comment.location.DataSize
	assert comment.raw == b'abcd'
	buff = io.BytesIO((make_dump([(COMMENT_A, b'abcd')])).read_bytes())
	assert comment.read_raw(buff) == comment.raw


def test_duplicate_same_name_comments_are_all_kept(make_dump):
	payload = [
		(COMMENT_W, b'A'),
		(COMMENT_W, WIDE('second')),
		(COMMENT_W, WIDE('third')),
	]
	mf = parse((make_dump(payload)).read_bytes())
	assert len(mf.comments) == 3
	assert [c.data for c in mf.comments] == [
		COMMENT_DECODE_ERROR, 'second', 'third'
	]
	# Backward-compatible attribute keeps the first record, never overwritten.
	assert mf.comment_w is mf.comments[0]
	# Each record's raw range is independent.
	assert mf.comments[1].raw == WIDE('second')
	assert mf.comments[2].raw == WIDE('third')


# --------------------------------------------------------------------------- #
# Sync / async / query order must not affect healthy comments
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize('order', [
	[(COMMENT_A, b'first'), (COMMENT_W, WIDE('wide'))],
	[(COMMENT_W, WIDE('wide')), (COMMENT_A, b'first')],
])
def test_ordering_does_not_change_healthy_comments(make_dump, order):
	mf = parse((make_dump(order)).read_bytes())
	assert mf.comment_a.data == 'first'
	assert mf.comment_w.data == 'wide'


def test_async_matches_sync(make_dump):
	payload = [
		(COMMENT_A, b'first'),
		(COMMENT_W, b'A'),
		(COMMENT_W, WIDE('wide')),
	]
	path = make_dump(payload)
	sync_mf = parse(path.read_bytes())
	async_mf = asyncio.run(AMinidumpFile.parse(str(path)))

	assert async_mf.comment_a.data == sync_mf.comment_a.data == 'first'
	assert len(async_mf.comments) == len(sync_mf.comments) == 3
	for ac, sc in zip(async_mf.comments, sync_mf.comments):
		assert type(ac) is type(sc)
		assert ac.data == sc.data
		assert ac.raw == sc.raw
		assert ac.location.Rva == sc.location.Rva
		assert ac.location.DataSize == sc.location.DataSize


def test_async_raw_reread(make_dump):
	payload = [(COMMENT_W, b'A'), (COMMENT_W, WIDE('NEIGHBOUR'))]
	path = make_dump(payload)
	amf = asyncio.run(AMinidumpFile.parse(str(path)))
	af = AsyncFile(str(path))
	try:
		truncated, neighbour = amf.comments
		assert asyncio.run(truncated.aread_raw(af)) == b'A'
		assert asyncio.run(neighbour.aread_raw(af)) == WIDE('NEIGHBOUR')
	finally:
		af.fhandle.close()


def test_corrupt_comment_does_not_abort_whole_parse(make_dump):
	# Other healthy streams alongside a corrupt comment must still parse.
	payload = [
		(COMMENT_W, b'\x00\xd8'),            # lone high surrogate -> error
		(COMMENT_A, b'still alive'),
	]
	mf = parse((make_dump(payload)).read_bytes())
	assert mf.comment_w.data == COMMENT_DECODE_ERROR
	assert mf.comment_a.data == 'still alive'


# --------------------------------------------------------------------------- #
# Direct class behaviour
# --------------------------------------------------------------------------- #
def test_from_bytes_states():
	healthy = CommentStreamW.from_bytes(WIDE('ok'))
	assert healthy.data == 'ok'
	assert healthy.raw == WIDE('ok')

	corrupt = CommentStreamW.from_bytes(b'z')
	assert corrupt.data == COMMENT_DECODE_ERROR
	assert corrupt.raw == b'z'

	empty = CommentStreamA.from_bytes(b'')
	assert empty.data == '' and empty.raw == b''


def test_to_bytes_returns_original_raw():
	corrupt = CommentStreamA.from_bytes(b'\xff\xfe')
	assert corrupt.to_bytes() == b'\xff\xfe'
	wide = CommentStreamW.from_bytes(WIDE('x'))
	assert wide.to_bytes() == WIDE('x')
