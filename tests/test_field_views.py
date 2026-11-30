import io
import json
import logging

from loguru import logger
from loguru._provenance import (
    BRIDGE_VIEW,
    FORMATTER_VIEW,
    BridgeViewSink,
    FormatterViewSink,
    JsonViewSink,
    ProvenanceTracker,
    build_patcher,
    record_view,
    visible_keys,
)


# Each team patches the same "ticket" field.  The global (shared) team and
# team A only publish through the formatter view, while team B's value is
# restricted to the standard logging bridge.
def global_patch(record):
    record["extra"]["ticket"] = "GLOBAL-1"


def local_patch_a(record):
    record["extra"]["ticket"] = "TEAM-A-7"


def local_patch_b(record):
    record["extra"]["ticket"] = "TEAM-B-9"


policies = {
    global_patch: ("global-team", (FORMATTER_VIEW,)),
    local_patch_a: ("team-a", (FORMATTER_VIEW,)),
    local_patch_b: ("team-b", (BRIDGE_VIEW,)),
}


class CapturingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def configure_sinks():
    raw_messages = []
    internal_stream = io.StringIO()
    json_stream = io.StringIO()
    bridge_handler = CapturingHandler()

    logger.add(raw_messages.append, format="{message}")
    logger.add(
        FormatterViewSink(internal_stream, "{extra[ticket]} {message}\n")
    )
    logger.add(JsonViewSink(json_stream))
    logger.add(BridgeViewSink(bridge_handler))

    return raw_messages, internal_stream, json_stream, bridge_handler


def test_same_named_field_follows_final_value_and_source():
    raw_messages, internal_stream, json_stream, bridge_handler = configure_sinks()

    patcher = build_patcher(
        policies,
        global_patcher=global_patch,
        local_patchers=(local_patch_a, local_patch_b),
    )
    logger.configure(patcher=patcher)

    # Record 1: global -> team A -> team B, so team B owns the final value.
    logger.info("first alert")
    # Record 2 reverses the two local replacements: team B -> team A wins.
    patcher_2 = build_patcher(
        policies,
        global_patcher=global_patch,
        local_patchers=(local_patch_b, local_patch_a),
    )
    logger.configure(patcher=patcher_2)
    logger.info("second alert")

    json_documents = [json.loads(line) for line in json_stream.getvalue().splitlines()]
    bridge_records = bridge_handler.records

    # --- The shared record still carries the final value for internal code. ---
    assert len(raw_messages) == 2
    assert raw_messages[0].record["extra"]["ticket"] == "TEAM-B-9"
    assert raw_messages[1].record["extra"]["ticket"] == "TEAM-A-7"

    # --- The internal text sink renders through the formatter view only. ---
    # Record 1's value is bridge-only, so the ticket is redacted; record 2's
    # value is formatter-allowed and is rendered.
    assert internal_stream.getvalue().splitlines() == [
        "<redacted> first alert",
        "TEAM-A-7 second alert",
    ]

    # --- JSON export keeps the formatter-allowed value, drops bridge-only. ---
    assert json_documents[0]["record"]["extra"] == {}
    assert json_documents[1]["record"]["extra"] == {"ticket": "TEAM-A-7"}

    # --- The logging bridge only sees values whose source allows it. ---
    assert len(bridge_records) == 2
    assert bridge_records[0].extra["ticket"] == "TEAM-B-9"
    assert "ticket" not in bridge_records[1].extra

    # --- Assertions based on the final value and its actual source. ---
    first = raw_messages[0].record
    second = raw_messages[1].record
    provenance_1 = ProvenanceTracker.provenance_of(first)
    provenance_2 = ProvenanceTracker.provenance_of(second)

    assert provenance_1["ticket"].source == "team-b"
    assert provenance_1["ticket"].sequence == 2
    assert provenance_1["ticket"].usages == (BRIDGE_VIEW,)
    assert provenance_2["ticket"].source == "team-a"
    assert provenance_2["ticket"].sequence == 2
    assert provenance_2["ticket"].usages == (FORMATTER_VIEW,)

    assert visible_keys(first, FORMATTER_VIEW) == set()
    assert visible_keys(first, BRIDGE_VIEW) == {"ticket"}
    assert visible_keys(second, FORMATTER_VIEW) == {"ticket"}
    assert visible_keys(second, BRIDGE_VIEW) == set()


def test_patchers_keep_global_then_local_execution_order():
    log = []

    def ordered_global(record):
        log.append("global")

    def ordered_local_1(record):
        log.append("local-1")

    def ordered_local_2(record):
        log.append("local-2")

    order_policies = {
        ordered_global: ("global-team", (FORMATTER_VIEW, BRIDGE_VIEW)),
        ordered_local_1: ("team-a", (FORMATTER_VIEW, BRIDGE_VIEW)),
        ordered_local_2: ("team-b", (FORMATTER_VIEW, BRIDGE_VIEW)),
    }
    patcher = build_patcher(
        order_policies,
        global_patcher=ordered_global,
        local_patchers=(ordered_local_1, ordered_local_2),
    )

    internal = []
    logger.add(internal.append)
    logger.configure(patcher=patcher)
    logger.info("ordering")

    assert log == ["global", "local-1", "local-2"]
    assert [step[0] for step in patcher.steps] == [
        "global-team",
        "team-a",
        "team-b",
    ]


def test_views_are_independent_and_do_not_mutate_the_record():
    raw_messages, internal_stream, json_stream, bridge_handler = configure_sinks()

    patcher = build_patcher(
        policies,
        global_patcher=global_patch,
        local_patchers=(local_patch_a, local_patch_b),
    )
    logger.configure(patcher=patcher)
    logger.info("isolation")

    record = raw_messages[0].record

    formatter_projection = record_view(record, FORMATTER_VIEW)
    bridge_projection = record_view(record, BRIDGE_VIEW)

    # The bridge-only value is hidden from the formatter view and vice versa.
    assert "ticket" not in formatter_projection["extra"]
    assert bridge_projection["extra"]["ticket"] == "TEAM-B-9"

    # The shared record still holds the final value plus private metadata.
    assert record["extra"]["ticket"] == "TEAM-B-9"
    assert "__field_provenance__" in record

    # Metadata never leaks into either projection.
    assert "__field_provenance__" not in formatter_projection
    assert "__field_provenance__" not in bridge_projection

    # Mutating a projection cannot affect the record or the other projection.
    bridge_projection["extra"]["ticket"] = "tampered"
    bridge_projection["extra"]["injected"] = True
    assert record["extra"]["ticket"] == "TEAM-B-9"
    assert record_view(record, BRIDGE_VIEW)["extra"]["ticket"] == "TEAM-B-9"
    assert "injected" not in record_view(record, BRIDGE_VIEW)["extra"]

    # The JSON document was produced from the formatter view only.
    json_document = json.loads(json_stream.getvalue())
    assert json_document["record"]["extra"] == {}

    bridge_record = bridge_handler.records[0]
    assert bridge_record.extra == {"ticket": "TEAM-B-9"}
