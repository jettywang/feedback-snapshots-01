import builtins
import io
import pathlib
import re
from datetime import datetime

import pytest

from loguru import logger

TEXT = "This\nIs\nRandom\nText\n123456789\nABC!DEF\nThis Is The End\n"


@pytest.fixture
def fileobj():
    with io.StringIO(TEXT) as file:
        yield file


def test_parse_file(tmp_path):
    file = tmp_path / "test.log"
    file.write_text(TEXT)
    result, *_ = list(logger.parse(file, r"(?P<num>\d+)"))
    assert result == dict(num="123456789")


def test_parse_fileobj(tmp_path):
    file = tmp_path / "test.log"
    file.write_text(TEXT)
    with open(str(file)) as fileobj:
        result, *_ = list(logger.parse(fileobj, r"^(?P<t>\w+)"))
    assert result == dict(t="This")


def test_parse_pathlib(tmp_path):
    file = tmp_path / "test.log"
    file.write_text(TEXT)
    result, *_ = list(logger.parse(pathlib.Path(str(file)), r"(?P<r>Random)"))
    assert result == dict(r="Random")


def test_parse_file_written_with_default_encoding(tmp_path, monkeypatch):
    builtins_open = builtins.open

    def non_utf8_locale_open(file, mode="r", *args, encoding=None, **kwargs):
        if encoding is None and "b" not in mode:
            encoding = "cp1252"
        return builtins_open(file, mode, *args, encoding=encoding, **kwargs)

    with monkeypatch.context() as context:
        context.setattr(builtins, "open", non_utf8_locale_open)

        file = tmp_path / "test.log"
        logger.add(file, format="{level.no} - {message}")
        logger.info("Être 日本語 🙂")
        logger.remove()

        result, *_ = list(logger.parse(file, r"(?P<lvl>\d+) - (?P<msg>.*)"))
        assert result == dict(lvl="20", msg="Être 日本語 🙂")


def test_parse_string_pattern(fileobj):
    result, *_ = list(logger.parse(fileobj, r"(?P<num>\d+)"))
    assert result == dict(num="123456789")


def test_parse_regex_pattern(fileobj):
    regex = re.compile(r"(?P<maj>[a-z]*![a-z]*)", flags=re.I)
    result, *_ = list(logger.parse(fileobj, regex))
    assert result == dict(maj="ABC!DEF")


def test_parse_multiline_pattern(fileobj):
    result, *_ = list(logger.parse(fileobj, r"(?P<text>This[\s\S]*Text\n)"))
    assert result == dict(text="This\nIs\nRandom\nText\n")


def test_parse_without_group(fileobj):
    result, *_ = list(logger.parse(fileobj, r"\d+"))
    assert result == {}


def test_parse_bytes():
    with io.BytesIO(b"Testing bytes!") as fileobj:
        result, *_ = list(logger.parse(fileobj, rb"(?P<ponct>[?!:])"))
    assert result == dict(ponct=b"!")


@pytest.mark.parametrize("chunk", [-1, 1, 2**16])
def test_chunk(fileobj, chunk):
    result, *_ = list(logger.parse(fileobj, r"(?P<a>[ABC]+)", chunk=chunk))
    assert result == dict(a="ABC")


def test_positive_lookbehind_pattern():
    text = "ab" * 100
    pattern = r"(?<=a)(?P<b>b)"
    with io.StringIO(text) as file:
        result = list(logger.parse(file, pattern, chunk=9))
    assert result == [dict(b="b")] * 100


def test_greedy_pattern():
    text = ("\n" + "a" * 100) * 1000
    pattern = r"\n(?P<a>a+)"
    with io.StringIO(text) as file:
        result = list(logger.parse(file, pattern, chunk=30))
    assert result == [dict(a="a" * 100)] * 1000


def test_cast_dict(tmp_path):
    file = tmp_path / "test.log"
    file.write_text("[123] [1.1] [2017-03-29 11:11:11]\n")
    regex = r"\[(?P<num>.*)\] \[(?P<val>.*)\] \[(?P<date>.*)\]"
    caster = dict(num=int, val=float, date=lambda d: datetime.strptime(d, "%Y-%m-%d %H:%M:%S"))
    result = next(logger.parse(file, regex, cast=caster))
    assert result == dict(num=123, val=1.1, date=datetime(2017, 3, 29, 11, 11, 11))


def test_cast_function(tmp_path):
    file = tmp_path / "test.log"
    file.write_text("[123] [1.1] [2017-03-29 11:11:11]\n")
    regex = r"\[(?P<num>.*)\] \[(?P<val>.*)\] \[(?P<date>.*)\]"

    def caster(groups):
        groups["num"] = int(groups["num"])
        groups["val"] = float(groups["val"])
        groups["date"] = datetime.strptime(groups["date"], "%Y-%m-%d %H:%M:%S")

    result = next(logger.parse(file, regex, cast=caster))
    assert result == dict(num=123, val=1.1, date=datetime(2017, 3, 29, 11, 11, 11))


def test_cast_with_irrelevant_arg(tmp_path):
    file = tmp_path / "test.log"
    file.write_text("[123] Blabla")
    regex = r"\[(?P<a>\d+)\] .*"
    caster = dict(a=int, b=float)
    result = next(logger.parse(file, regex, cast=caster))
    assert result == dict(a=123)


def test_cast_with_irrelevant_value(tmp_path):
    file = tmp_path / "test.log"
    file.write_text("[123] Blabla")
    regex = r"\[(?P<a>\d+)\] (?P<b>.*)"
    caster = dict(a=int)
    result = next(logger.parse(file, regex, cast=caster))
    assert result == dict(a=123, b="Blabla")


@pytest.mark.parametrize("file", [object(), 123, dict])
def test_invalid_file(file):
    with pytest.raises(TypeError):
        next(logger.parse(file, r"pattern"))


@pytest.mark.parametrize("pattern", [object(), 123, dict])
def test_invalid_pattern(fileobj, pattern):
    with pytest.raises(TypeError):
        next(logger.parse(fileobj, pattern))


@pytest.mark.parametrize("cast", [object(), 123])
def test_invalid_cast(fileobj, cast):
    with pytest.raises(TypeError):
        next(logger.parse(fileobj, r"pattern", cast=cast))


LOCATED_TEXT = (
    "INFO 開始\n"
    "INFO 開始\n"
    "INFO 日本語のメッセージ\n"
    "INFO 終了\n"
)
LOCATED_PATTERN = r"(?m)^(?P<lvl>\w+) (?P<msg>.+)$"


def _located_text(chunk):
    with io.StringIO(LOCATED_TEXT) as file:
        return list(logger.parse(file, LOCATED_PATTERN, include_location=True, chunk=chunk))


def _expected_spans(text, pattern):
    return [(m.start(), m.end()) for m in re.finditer(pattern, text)]


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 7, 64, 2**16])
def test_located_text_spans_are_chunk_independent(chunk):
    results = _located_text(chunk)
    assert [(r.span.start, r.span.end) for r in results] == _expected_spans(
        LOCATED_TEXT, LOCATED_PATTERN
    )
    assert all(r.span.unit == "characters" for r in results)
    assert all(r.source.kind == "text" for r in results)
    assert all(r.source.unit == "characters" for r in results)
    expected = ["開始", "開始", "日本語のメッセージ", "終了"]
    assert [r.groups["msg"] for r in results] == expected


def test_located_duplicate_text_gets_distinct_spans():
    results = _located_text(chunk=4)
    assert results[0].groups == results[1].groups
    assert results[0].span != results[1].span
    assert results[1].span.start == results[0].span.end + 1


@pytest.mark.parametrize("chunk", [1, 3, 7, 2**16])
def test_located_bytes_reports_byte_offsets(chunk):
    data = LOCATED_TEXT.encode("utf8")
    with io.BytesIO(data) as file:
        results = list(
            logger.parse(
                file, LOCATED_PATTERN.encode("utf8"), include_location=True, chunk=chunk
            )
        )
    assert [(r.span.start, r.span.end) for r in results] == _expected_spans(
        data, LOCATED_PATTERN.encode("utf8")
    )
    assert all(r.span.unit == "bytes" for r in results)
    assert all(r.source.kind == "bytes" for r in results)
    assert all(r.raw == data[r.span.start : r.span.end] for r in results)


def test_located_local_file_reports_archive_identity(tmp_path):
    file = tmp_path / "archive.log"
    file.write_text(LOCATED_TEXT, encoding="utf8")
    results = list(logger.parse(file, LOCATED_PATTERN, include_location=True, chunk=4))
    assert all(r.source.kind == "text" for r in results)
    assert all(r.source.seekable for r in results)
    assert all(r.source.name == str(file) for r in results)
    text = file.read_text(encoding="utf8")
    assert all(r.raw == text[r.span.start : r.span.end] for r in results)


class _NonSeekable(io.StringIO):
    def seekable(self):
        return False


def test_located_non_seekable_stream_keeps_offsets():
    file = _NonSeekable(LOCATED_TEXT)
    results = list(logger.parse(file, LOCATED_PATTERN, include_location=True, chunk=3))
    assert all(not r.source.seekable for r in results)
    expected = ["開始", "開始", "日本語のメッセージ", "終了"]
    assert [r.groups["msg"] for r in results] == expected
    assert [(r.span.start, r.span.end) for r in results] == _expected_spans(
        LOCATED_TEXT, LOCATED_PATTERN
    )


@pytest.mark.parametrize("chunk", [1, 4, 2**16])
def test_located_cast_error_is_reported_and_keeps_going(chunk):
    text = "10:A\nnot-a-number:B\n30:C\n"
    pattern = r"(?m)^(?P<num>[^:\n]+):(?P<val>\w)$"
    with io.StringIO(text) as file:
        results = list(
            logger.parse(file, pattern, cast={"num": int}, include_location=True, chunk=chunk)
        )
    assert [r.status for r in results] == ["ok", "cast_error", "ok"]
    assert results[1].groups == {"num": "not-a-number", "val": "B"}
    assert isinstance(results[1].error, ValueError)
    assert results[0].groups == {"num": 10, "val": "A"}
    assert results[2].groups == {"num": 30, "val": "C"}
    assert [(r.span.start, r.span.end) for r in results] == _expected_spans(text, pattern)


def test_located_cast_error_does_not_erase_confirmed_prefix():
    text = "10:A\nnot-a-number:B\n30:C\n"
    pattern = r"(?m)^(?P<num>[^:\n]+):(?P<val>\w)$"
    with io.StringIO(text) as file:
        results = list(
            logger.parse(file, pattern, cast={"num": int}, include_location=True, chunk=2)
        )
    confirmed_after_error = results[1].confirmed_span
    assert confirmed_after_error.start == 0
    assert confirmed_after_error.end == results[1].span.end
    assert results[1].span.end < results[2].span.start
    assert results[2].span.start == results[1].span.end + 1


def test_located_truncated_tail_is_flagged_incomplete():
    text = "10:A\n20:B"
    pattern = r"(?m)^(?P<num>\d+):(?P<val>\w)$"
    with io.StringIO(text) as file:
        results = list(logger.parse(file, pattern, include_location=True, chunk=2))
    assert [r.status for r in results] == ["ok", "incomplete"]
    assert results[-1].complete is False
    assert results[-1].confirmed_span.end == results[-1].span.start


def test_located_unparsed_tail_is_reported():
    text = "10:A\n20:B\ngarbage without newline trailing"
    pattern = r"(?m)^(?P<num>\d+):(?P<val>\w)$"
    with io.StringIO(text) as file:
        results = list(logger.parse(file, pattern, include_location=True, chunk=4))
    assert [r.status for r in results] == ["ok", "ok", "unparsed_tail"]
    tail = results[-1]
    assert tail.raw == "\ngarbage without newline trailing"
    assert tail.confirmed_span.end == results[-1].span.start


class _DecodingStream:
    def __init__(self, text, error):
        self._text = text
        self._error = error
        self._failed = False

    def read(self, size=-1):
        if size == 0:
            return ""
        if self._failed:
            return ""
        self._failed = True
        raise self._error


def test_located_decode_error_preserves_confirmed_prefix():
    error = UnicodeDecodeError("utf8", b"\xff\xfe", 0, 2, "invalid start byte")
    stream = _DecodingStream("INFO 開始\n", error)
    results = list(
        logger.parse(stream, r"(?m)^(?P<lvl>\w+) (?P<msg>.+)$", include_location=True, chunk=1)
    )
    assert [r.status for r in results] == ["decode_error"]
    assert results[0].error is error
    assert results[0].span is None
    assert results[0].complete is False
    assert results[0].confirmed_span.unit == "characters"


class _PartialDecodingStream:
    """Yield one decoded chunk, then raise on the next read."""

    def __init__(self, text, error):
        self._text = text
        self._error = error
        self._calls = 0

    def read(self, size=-1):
        if size == 0:
            return ""
        self._calls += 1
        if self._calls == 1:
            return self._text
        raise self._error


def test_located_decode_error_keeps_matches_from_decoded_prefix():
    error = UnicodeDecodeError("utf8", b"\xff\xfe", 0, 2, "invalid start byte")
    stream = _PartialDecodingStream("INFO 開始\nINFO 終了\n", error)
    results = list(
        logger.parse(stream, r"(?m)^(?P<lvl>\w+) (?P<msg>.+)$", include_location=True, chunk=1)
    )
    assert [r.groups.get("msg") for r in results[:-1]] == ["開始", "終了"]
    assert all(r.status == "ok" and r.complete for r in results[:-1])
    assert results[-1].status == "decode_error"
    assert results[-1].error is error
    assert results[-1].confirmed_span.start == 0
    assert results[-1].confirmed_span.end == len("INFO 開始\nINFO 終了\n")


def test_located_disabled_keeps_existing_behavior(fileobj):
    results = list(logger.parse(fileobj, r"(?P<num>\d+)"))
    assert results == [dict(num="123456789")]


def test_located_disabled_still_raises_cast_errors():
    file = io.StringIO("value\n")
    with pytest.raises(ValueError):
        list(logger.parse(file, r"(?P<v>\w+)", cast={"v": int}))


def test_located_seeked_binary_source_reports_absolute_offsets():
    data = b"PREFIX 10:A\n20:B\n"
    with io.BytesIO(data) as file:
        file.seek(len(b"PREFIX "))
        results = list(
            logger.parse(
                file, rb"(?m)^(?P<num>\d+):(?P<val>\w)$", include_location=True, chunk=3
            )
        )
    assert [(r.span.start, r.span.end) for r in results] == [
        (len(b"PREFIX "), len(b"PREFIX ") + 4),
        (len(b"PREFIX ") + 5, len(b"PREFIX ") + 9),
    ]
    assert all(r.raw == data[r.span.start : r.span.end] for r in results)


def test_located_text_source_reports_character_offsets_not_bytes():
    text = "日本語:x\n"
    with io.StringIO(text) as file:
        (result,) = list(
            logger.parse(file, r"(?m)^(?P<msg>.+)$", include_location=True, chunk=2)
        )
    assert result.span.unit == "characters"
    assert (result.span.start, result.span.end) == (0, len(text) - 1)
    assert result.raw == "日本語:x"
    assert len(text.encode("utf8")) > result.span.end


def test_located_unseekable_binary_stream_still_reports_offsets():
    class NonSeekableBytes(io.BytesIO):
        def seekable(self):
            return False

    data = b"10:A\n20:B\n"
    file = NonSeekableBytes(data)
    results = list(
        logger.parse(file, rb"(?m)^(?P<num>\d+):(?P<val>\w)$", include_location=True, chunk=1)
    )
    assert all(not r.source.seekable for r in results)
    assert [(r.span.start, r.span.end) for r in results] == [(0, 4), (5, 9)]


def test_located_seeked_binary_source_without_match_reports_relative_tail():
    data = b"PREFIX no-match-here"
    with io.BytesIO(data) as file:
        file.seek(len(b"PREFIX "))
        (result,) = list(
            logger.parse(file, rb"(?m)^(?P<num>\d+)", include_location=True, chunk=2)
        )
    assert result.status == "unparsed_tail"
    assert result.raw == b"no-match-here"
    assert (result.span.start, result.span.end) == (len(b"PREFIX "), len(data))
