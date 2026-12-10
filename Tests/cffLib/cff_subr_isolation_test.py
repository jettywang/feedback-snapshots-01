"""Regression tests for CFF shared-subroutine truncation and preview reconciliation.

The scenario (feedback task 78149) is an offline CFF asset whose shared
local subroutine is missing its tail.  Glyphs depending on that subroutine
must fail with stable, scoped attribution and no publishable outline digest;
the two healthy glyphs with their own independent subroutines, together with
a healthy shared subroutine, must keep identical outlines in every access
order and under concurrent requests.
"""

from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
import time

import pytest

from fontTools.cffLib import CFFIndexError, Index, SubrsIndex
from fontTools.cffLib.preview import CFFPreviewService, outline_digest
from fontTools.fontBuilder import FontBuilder
from fontTools.misc.psCharStrings import CharStringDecodeError, T2CharString
from fontTools.pens.recordingPen import RecordingPen
from fontTools.ttLib import TTFont


DATA_DIR = Path(__file__).parent / "data"
ORDER = [".notdef", "bad", "bad2", "h1", "h2", "shared_a", "shared_b"]
BIAS = 107  # four local subroutines -> calcSubrBias returns 107

# local-subr #0: one complete rlineto segment, then a shortInt operand
# (prefix 28 = 0x1c) whose two operand bytes are cut after one byte: the
# shared subroutine's tail was not fully included in the offline asset.
BAD_TRUNCATED_SUBR = bytes.fromhex("ef8b051c01")
# A prefix cut at an instruction boundary leaving one operand on the shared
# stack; the caller's endchar then fails while unpacking SEAC arguments.
BAD_BOUNDARY_PREFIX = bytes.fromhex("ef8b058bdb0527")


def compiled(program):
    char_string = T2CharString(program=list(program))
    char_string.compile()
    return char_string.bytecode


HEALTHY_SUBRS = [
    compiled([40, 60, "rlineto", 80, 0, "rlineto", -120, 0, "rlineto", "return"]),
    compiled([0, 90, "rlineto", 70, 0, "rlineto", 0, -90, "rlineto", "return"]),
    compiled([25, 25, "rlineto", 25, 25, "rlineto", -50, 0, "rlineto", "return"]),
]
NOTDEF = compiled(
    [
        0, 0, "rmoveto",
        200, 0, "rlineto", 0, 200, "rlineto",
        -200, 0, "rlineto", 0, -200, "rlineto",
        "endchar",
    ]
)


def glyph_program(x, y, subr_index):
    return [x, y, "rmoveto", subr_index - BIAS, "callsubr", "endchar"]


def build_isolation_font(bad_subr=BAD_TRUNCATED_SUBR):
    builder = FontBuilder(1000, isTTF=False)
    builder.setupGlyphOrder(ORDER)
    builder.setupCharacterMap({})
    char_strings = {
        ".notdef": T2CharString(bytecode=NOTDEF),
        "bad": T2CharString(program=glyph_program(10, 10, 0)),
        "bad2": T2CharString(program=glyph_program(60, 60, 0)),
        "h1": T2CharString(program=glyph_program(20, 20, 1)),
        "h2": T2CharString(program=glyph_program(30, 30, 2)),
        "shared_a": T2CharString(program=glyph_program(40, 40, 3)),
        "shared_b": T2CharString(program=glyph_program(50, 50, 3)),
    }
    subrs = SubrsIndex()
    for bytecode in [bad_subr, *HEALTHY_SUBRS]:
        subrs.append(T2CharString(bytecode=bytes(bytecode)))
    builder.setupCFF(
        "CffSubrIsolation",
        {"FamilyName": "CffSubrIsolation", "FontName": "CffSubrIsolation"},
        char_strings,
        {"Subrs": subrs, "defaultWidthX": 0, "nominalWidthX": 0},
    )
    builder.setupHorizontalMetrics({name: (500, 0) for name in ORDER})
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupNameTable(
        {"familyName": "CffSubrIsolation", "styleName": "Regular"}
    )
    builder.setupOS2()
    builder.setupPost()
    # This is a pre-built damaged asset; saving must not recalc bboxes by
    # drawing the truncated subroutine through the compile path.
    builder.font.recalcBBoxes = False
    output = BytesIO()
    builder.font.save(output)
    return output.getvalue()


def build_healthy_small_font(index):
    order = [".notdef", "a", "b", "c"]
    builder = FontBuilder(1000, isTTF=False)
    builder.setupGlyphOrder(order)
    builder.setupCharacterMap({97 + index % 26: "a"})
    char_strings = {
        ".notdef": T2CharString(
            program=[
                0, 0, "rmoveto", 100, 0, "rlineto", 0, 100, "rlineto",
                -100, 0, "rlineto", 0, -100, "rlineto", "endchar",
            ]
        ),
        "a": T2CharString(program=[10, 10, "rmoveto", -107, "callsubr", "endchar"]),
        "b": T2CharString(program=[20, 20, "rmoveto", -107, "callsubr", "endchar"]),
        "c": T2CharString(
            program=[
                30, 30, "rmoveto",
                40, 0, "rlineto", 0, 40, "rlineto",
                -40, 0, "rlineto", 0, -40, "rlineto", "endchar",
            ]
        ),
    }
    subrs = SubrsIndex()
    subrs.append(
        T2CharString(
            program=[
                30 + index % 5, 0, "rlineto", 0, 40, "rlineto",
                -(30 + index % 5), 0, "rlineto", 0, -40, "rlineto", "return",
            ]
        )
    )
    builder.setupCFF(
        "Healthy%03d" % index,
        {"FamilyName": "Healthy%03d" % index},
        char_strings,
        {"Subrs": subrs, "defaultWidthX": 0, "nominalWidthX": 0},
    )
    builder.setupHorizontalMetrics({name: (500, 0) for name in order})
    builder.setupHorizontalHeader()
    builder.setupNameTable(
        {"familyName": "Healthy%03d" % index, "styleName": "Regular"}
    )
    builder.setupOS2()
    builder.setupPost()
    builder.font.recalcBBoxes = False
    output = BytesIO()
    builder.font.save(output)
    return output.getvalue()


@pytest.fixture(scope="module")
def damaged_data():
    return build_isolation_font()


def reference_digests(data, names=("h1", "h2", "shared_a", "shared_b", ".notdef")):
    font = TTFont(BytesIO(data))
    glyph_set = font.getGlyphSet()
    digests = {}
    for name in names:
        pen = RecordingPen()
        glyph_set[name].draw(pen)
        digests[name] = outline_digest(pen.value)
    return digests


def test_glyph_directory_lists_all_names(damaged_data):
    font = TTFont(BytesIO(damaged_data))
    assert font.getGlyphOrder() == ORDER
    top = font["CFF "].cff[0]
    assert list(top.CharStrings.keys()) == ORDER


def test_healthy_outlines_match_independent_open_in_every_order(damaged_data):
    reference = reference_digests(damaged_data)
    orders = [
        ["bad", "bad2", "h1", "h2", "shared_a", "shared_b"],
        ["h1", "h2", "shared_a", "shared_b", "bad", "bad2"],
        ["shared_b", "shared_a", "h2", "h1", "bad2", "bad"],
        ["bad", "h1", "bad2", "h2", "shared_a", "shared_b"],
    ]
    healthy = ("h1", "h2", "shared_a", "shared_b")
    for order in orders:
        with CFFPreviewService(BytesIO(damaged_data)) as service:
            records = service.preview_many(order)
        by_name = {record.name: record for record in records}
        for name in healthy:
            record = by_name[name]
            assert record.status == "ok", record.error
            assert record.digest == reference[name], (order, name)

    # Raw glyph-set path: drawing the damaged glyph first must not change the
    # healthy glyphs drawn afterwards on the same font/glyph set.
    font = TTFont(BytesIO(damaged_data))
    glyph_set = font.getGlyphSet()
    with pytest.raises(CharStringDecodeError):
        glyph_set["bad"].draw(RecordingPen())
    for name in healthy:
        pen = RecordingPen()
        glyph_set[name].draw(pen)
        assert outline_digest(pen.value) == reference[name]


def test_damaged_shared_subr_attribution_and_no_digest(damaged_data):
    with CFFPreviewService(BytesIO(damaged_data)) as service:
        report = service.dependency_report()
        bad_subr = next(
            subr
            for subr in report["subroutines"]
            if subr["scope"] == "local-subr" and subr["index"] == 0
        )
        assert bad_subr["range"] is not None
        start, end = bad_subr["range"]
        assert end - start == len(BAD_TRUNCATED_SUBR)
        assert bad_subr["dependents"] == ["bad", "bad2"]
        assert bad_subr["status"] == "incomplete"

        diagnostics = [
            diagnostic
            for diagnostic in report["diagnostics"]
            if diagnostic["target"]["scope"] == "local-subr"
            and diagnostic["target"]["index"] == 0
        ]
        assert len(diagnostics) == 1
        diagnostic = diagnostics[0]
        assert diagnostic["dependents"] == ["bad", "bad2"]
        assert diagnostic["error"]["type"] == "CharStringDecodeError"
        assert diagnostic["error"]["offset"] == 4
        assert diagnostic["error"]["length"] == len(BAD_TRUNCATED_SUBR)

        for glyph_name in ("bad", "bad2"):
            record = service.preview(glyph_name)
            assert record.status == "error"
            assert record.digest is None
            assert record.operations is None
            error = record.error
            assert error["type"] == "CharStringDecodeError"
            assert error["callChain"] == ["glyph:%s" % glyph_name, "local-subr#0"]
            assert error["subroutine"]["range"] == [start, end]
            assert error["subroutine"]["dependents"] == ["bad", "bad2"]

    char_string = TTFont(BytesIO(damaged_data))["CFF "].cff[0].CharStrings["bad"]
    with pytest.raises(CharStringDecodeError):
        char_string.draw(RecordingPen())


def test_subroutine_trace_records_call_and_failed_return(damaged_data):
    with CFFPreviewService(BytesIO(damaged_data)) as service:
        bad = service.preview("bad", trace=True)
        events = bad.trace
        call = next(
            event
            for event in events
            if event["event"] == "subroutine_call"
            and event["scope"] == "local"
            and event["index"] == 0
        )
        ret = next(
            event
            for event in events
            if event["event"] == "subroutine_return"
            and event["scope"] == "local"
            and event["index"] == 0
        )
        assert events.index(call) < events.index(ret)
        assert ret["ok"] is False
        assert call["range"] is not None

        healthy = service.preview("h1", trace=True)
        assert healthy.status == "ok"
        assert any(
            event["event"] == "subroutine_return"
            and event["scope"] == "local"
            and event["index"] == 1
            and event["ok"] is True
            for event in healthy.trace
        )


def test_concurrent_requests_reconcile_item_by_item(damaged_data):
    with CFFPreviewService(BytesIO(damaged_data)) as service:
        serial = service.preview_many(ORDER)
        serial_by_name = {record.name: record for record in serial}

    # A fresh service: the concurrent batch performs the first lazy INDEX
    # reads and the bytecode->program cache transitions for every glyph and
    # shared subroutine at the same time.
    with CFFPreviewService(BytesIO(damaged_data)) as fresh_service:
        concurrent = fresh_service.preview_many(ORDER, concurrency=16)
    reconciliation = CFFPreviewService.reconcile(concurrent, serial)
    assert reconciliation["ok"]
    assert all(item["match"] for item in reconciliation["items"])

    with CFFPreviewService(BytesIO(damaged_data)) as service:
        def request_signature(name):
            record = service.preview(name)
            subroutine = (record.error or {}).get("subroutine") or {}
            return (
                record.status,
                record.digest,
                (record.error or {}).get("type"),
                subroutine.get("index"),
                subroutine.get("dependents"),
            )

        names = ORDER * 8
        with ThreadPoolExecutor(max_workers=16) as pool:
            observed = list(pool.map(request_signature, names))
        expected_by_name = {}
        for name in ORDER:
            expected_record = serial_by_name[name]
            expected_subroutine = (expected_record.error or {}).get("subroutine") or {}
            expected_by_name[name] = (
                expected_record.status,
                expected_record.digest,
                (expected_record.error or {}).get("type"),
                expected_subroutine.get("index"),
                expected_subroutine.get("dependents"),
            )
        for name, signature in zip(names, observed):
            assert signature == expected_by_name[name], (name, signature)


def test_healthy_independent_and_shared_subroutines_stay_usable(damaged_data):
    with CFFPreviewService(BytesIO(damaged_data)) as service:
        report = service.dependency_report()
        by_key = {
            (subr["scope"], subr["index"]): subr for subr in report["subroutines"]
        }
        assert by_key[("local-subr", 1)]["dependents"] == ["h1"]
        assert by_key[("local-subr", 2)]["dependents"] == ["h2"]
        assert by_key[("local-subr", 3)]["dependents"] == [
            "shared_a",
            "shared_b",
        ]
        expected = reference_digests(damaged_data)
        for name in ("h1", "h2", "shared_a", "shared_b"):
            record = service.preview(name)
            assert record.status == "ok"
            assert record.digest == expected[name]

    with CFFPreviewService(BytesIO(damaged_data)) as other:
        for name in ("h1", "h2"):
            assert other.preview(name).digest == expected[name]


def test_boundary_truncation_failure_is_order_stable():
    data = build_isolation_font(BAD_BOUNDARY_PREFIX)
    reference = reference_digests(data)
    healthy = ("h1", "h2", "shared_a", "shared_b")

    with CFFPreviewService(BytesIO(data)) as service:
        first_bad = service.preview("bad")
        assert first_bad.status == "error"
        assert first_bad.error["type"] == "CharStringDecodeError"
        after = service.preview_many(healthy)
    for record in after:
        assert record.status == "ok"
        assert record.digest == reference[record.name]

    with CFFPreviewService(BytesIO(data)) as service:
        records = service.preview_many(
            ("shared_b", "shared_a", "h2", "h1", "bad2", "bad")
        )
    by_name = {record.name: record for record in records}
    for name in healthy:
        assert by_name[name].status == "ok"
        assert by_name[name].digest == reference[name]
    assert by_name["bad"].status == "error"
    # bad2 depends on the same truncated shared subroutine, so it must fail
    # with the same stable attribution rather than borrowing a neighbour.
    assert by_name["bad2"].status == "error"
    assert by_name["bad2"].error["type"] == "CharStringDecodeError"


def test_index_short_read_is_scoped_cff_index_error():
    index = Index.__new__(Index)
    index.items = [None]
    index.offsets = [1, 100]
    index.offsetBase = 0
    index.file = BytesIO(b"abc")
    index.itemKind = "local-subr"
    with pytest.raises(CFFIndexError) as exc_info:
        index[0]
    error = exc_info.value
    assert error.kind == "local-subr"
    assert error.range == (1, 100)
    assert error.available == 2


@pytest.mark.parametrize("filename", ["CFFToCFF2-1.otf"])
def test_preview_service_on_shipped_cff_fixture(filename):
    path = DATA_DIR / filename
    if not path.exists():
        pytest.skip("CFF test data missing: %s" % path)
    with CFFPreviewService(str(path)) as service:
        records = service.preview_many()
    assert records
    assert all(record.status == "ok" for record in records), [
        record.as_dict()
        for record in records
        if record.status != "ok"
    ]


def test_one_hundred_healthy_small_fonts_within_five_seconds():
    start = time.perf_counter()
    for index in range(100):
        data = build_healthy_small_font(index)
        with CFFPreviewService(BytesIO(data)) as service:
            records = service.preview_many()
        assert all(record.status == "ok" for record in records), [
            record.as_dict()
            for record in records
            if record.status != "ok"
        ]
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, "100 healthy small fonts took %.3fs" % elapsed
