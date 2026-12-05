# Rehearsal for style-map provenance and publication classification.
#
# Run from the repository root:
#
#   .venv/bin/python examples/style_classification/style_classification_rehearsal.py
#
# The script drives the real conversion entry points and prints, per stage,
# the Word style read from the document, the mapping priority table, the rule
# that actually matched, the resulting HTML node type, and the publication
# level derived from the original Word label.

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, _ROOT)

import mammoth
from mammoth import audit


FIXTURE = os.path.join(_ROOT, "tests", "test-data", "classification.docx")
SITE_STYLE_MAP = "p[style-name='Internal Note'] => div.internal-note\n"
SITE_RULE = "p[style-name='Internal Note'] => div.internal-note"


def main():
    failures = []

    _section("1. document + embedded map (no site map)")
    with open(FIXTURE, "rb") as fileobj:
        result = mammoth.convert_to_html(fileobj)
    _report(result)
    _check_stage_1(result, failures)

    _section("2. document + embedded map + site map")
    with open(FIXTURE, "rb") as fileobj:
        result = mammoth.convert_to_html(fileobj, style_map=SITE_STYLE_MAP)
    _report(result)
    _check_stage_2(result, failures)

    _section("3. site map wins, then its approved rule is disabled")
    with open(FIXTURE, "rb") as fileobj:
        result = mammoth.convert_to_html(
            fileobj,
            style_map=SITE_STYLE_MAP,
            disabled_style_mappings=[SITE_RULE],
        )
    _report(result)
    _check_stage_3(result, failures)

    _section("4. candidate map misses, normal default applies")
    with open(FIXTURE, "rb") as fileobj:
        result = mammoth.convert_to_html(
            fileobj,
            style_map="p[style-name='Internal Note 2'] => div.internal-note",
        )
    _report(result)
    _check_stage_4(result, failures)

    if failures:
        print("FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1
    else:
        print("OVERALL: PASS")
        return 0


def _check_stage_1(result, failures):
    note = _paragraph(result, 0)
    _assert(failures, note.level == "internal", "stage 1: note level must come from the Word label")
    _assert(failures, note.mapping_source == "embedded", "stage 1: embedded map should win over defaults")
    _assert(failures, note.node_type == "p", "stage 1: downstream node should be p")


def _check_stage_2(result, failures):
    note = _paragraph(result, 0)
    _assert(failures, note.mapping_source == "custom", "stage 2: site map should outrank embedded")
    _assert(failures, note.mapping_priority == 0, "stage 2: site rule should be considered first")
    _assert(failures, note.node_type == "div", "stage 2: downstream node should come from the site rule")
    _assert(failures, note.level == "internal", "stage 2: a div tag must not change the level")


def _check_stage_3(result, failures):
    note = _paragraph(result, 0)
    disabled = [c for c in note.mapping_candidates
                if c.source == "custom" and c.priority == 0]
    _assert(failures, len(disabled) == 1 and not disabled[0].enabled,
            "stage 3: the site rule should be recorded as disabled")
    _assert(failures, note.mapping_source == "embedded",
            "stage 3: disabled rule must fall through to the embedded map")
    _assert(failures, note.node_type == "p", "stage 3: downstream node should be p")
    _assert(failures, note.level == "internal", "stage 3: fallback must not lose the Word label level")


def _check_stage_4(result, failures):
    note = _paragraph(result, 0)
    missed = [c for c in note.mapping_candidates
              if c.source == "custom" and c.priority == 0]
    _assert(failures, len(missed) == 1 and not missed[0].matched,
            "stage 4: candidate site rule should be recorded as a miss")
    _assert(failures, note.mapping_source == "embedded",
            "stage 4: the embedded rule should win after the candidate miss")
    _assert(failures, note.matched_mapping == "p[style-name='Internal Note'] => p",
            "stage 4: the embedded rule should be credited")
    _assert(failures, note.node_type == "p", "stage 4: downstream node should be p")
    _assert(failures, note.level == "internal", "stage 4: level still comes from the Word label")

    unstyled = _paragraph(result, 1)
    _assert(failures, unstyled.mapping_source == "fallback",
            "stage 4: a paragraph with no winning rule uses the built-in fallback")
    _assert(failures, unstyled.fallback is True,
            "stage 4: the fallback must be marked explicitly")
    _assert(failures, unstyled.node_type == "p",
            "stage 4: the normal default node type should be p")


def _assert(failures, condition, message):
    if not condition:
        failures.append(message)


def _paragraph(result, index):
    return result.audit.paragraphs[index]


def _section(title):
    print("=" * 78)
    print(title)
    print("=" * 78)


def _report(result):
    print("HTML:", result.value)
    if result.messages:
        print("messages:", [message.message for message in result.messages])
    print("audit options:", result.audit.options)
    print()

    for paragraph in result.audit.paragraphs:
        print("paragraph {0}: {1!r}".format(paragraph.index, paragraph.text))
        print("  word style: id={0!r} name={1!r} resolution={2}".format(
            paragraph.style_id, paragraph.style_name, paragraph.style_resolution))
        if paragraph.fallback:
            print("  matched: none (built-in fallback {0!r})".format(
                paragraph.fallback_mapping))
        else:
            print("  matched: {0!r} source={1} priority={2}".format(
                paragraph.matched_mapping, paragraph.mapping_source, paragraph.mapping_priority))
        print("  node: path={0!r} tag={1!r} fresh={2}".format(
            paragraph.html_path, paragraph.node_type, paragraph.node_is_fresh))
        print("  level: {0} (label={1!r}, evidence={2})".format(
            paragraph.level, paragraph.label, paragraph.label_evidence))
        print("  evidence: {0}".format(paragraph.level_evidence))

        for candidate in _interesting_candidates(paragraph):
            print("    candidate source={0} priority={1} enabled={2} matched={3}: {4}".format(
                candidate.source, candidate.priority, candidate.enabled,
                candidate.matched, candidate.reason))
            print("      {0}".format(candidate.text))
        print()


def _interesting_candidates(paragraph):
    return paragraph.mapping_candidates


if __name__ == "__main__":
    sys.exit(main())
