#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Acceptance check for decision-driven revision publication.

Builds the synthetic scenario required by the task (one image shared by
an approved reference and a withheld revision, ordinary text, a pending
inline revision, a pending wrapped table row with text and an image, and
a rejected deletion paragraph) and exercises the three downstream exits:

1. public HTML produced by Mammoth from the decision-resolved DOCX;
2. the actual full-text index material (Mammoth raw-text accessor);
3. image callbacks and the derived asset links the platform builds.

It then compares the public artifacts against the retained internal
baseline (original bytes, original Mammoth HTML/index, internal image
callbacks and the untouched revision XML/package parts).

Run from the repository root with the project virtualenv::

    .venv/bin/python recipes/revision_publication_check.py

The script exits non-zero if any leakage or integrity assertion fails and
writes an evidence bundle under ``$TMPDIR/revision-publication-evidence``.
"""

from __future__ import print_function

import hashlib
import io
import json
import os
import sys
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import mammoth  # noqa: E402
from mammoth.revisions import (  # noqa: E402
    UnknownRevisionIdentityError,
    publish_revision_view,
)
from tests.revision_scenario import (  # noqa: E402
    AFTER_DELETION_TEXT,
    APPROVED_IMAGE_ALT,
    APPROVED_INSERT_TEXT,
    DECISIONS,
    HELD_INLINE_TEXT,
    HELD_ROW_TEXT,
    OPEN_TEXT,
    PENDING_SHARED_IMAGE_ALT,
    RESTORED_DELETION_TEXT,
    SECRET_IMAGE_ALT,
    TABLE_OPEN_TEXT,
    UNKNOWN_IDENTITY_TEXT,
    build_anonymous_revision_docx,
    build_revision_scenario,
)


class CheckCollector(object):
    def __init__(self):
        self.checks = []

    def check(self, name, condition, detail=""):
        self.checks.append((name, bool(condition), detail))
        marker = "PASS" if condition else "FAIL"
        print("  [{0}] {1}".format(marker, name))
        if detail and not condition:
            print("         {0}".format(detail))
        return condition

    def section(self, title):
        print()
        print("=" * 78)
        print(title)
        print("=" * 78)

    @property
    def passed(self):
        return all(ok for _name, ok, _detail in self.checks)

    def counts(self):
        passed = sum(1 for _n, ok, _d in self.checks if ok)
        return passed, len(self.checks) - passed


def make_platform_image_converter(callback_log, asset_dir=None):
    """Mimic the platform image callback: record bytes and derive a link."""

    @mammoth.images.img_element
    def convert_image(image):
        with image.open() as stream:
            data = stream.read()
        digest = hashlib.sha256(data).hexdigest()
        extension = mammoth.images.image_filename_extension(image) or "bin"
        derived_name = "{0}.{1}".format(digest[:16], extension)
        src = "/public/assets/{0}".format(derived_name)
        callback_log.append({
            "alt_text": image.alt_text,
            "content_type": image.content_type,
            "sha256": digest,
            "size": len(data),
            "derived_src": src,
        })
        if asset_dir is not None:
            with open(os.path.join(asset_dir, derived_name), "wb") as dest:
                dest.write(data)
        return {"src": src}

    return convert_image


def write_evidence(evidence_dir, result, link_log, scenario, checks):
    assets_dir = os.path.join(evidence_dir, "assets")
    os.makedirs(assets_dir, exist_ok=True)

    with open(os.path.join(evidence_dir, "public.html"), "w", encoding="utf-8") as f:
        f.write(result.public_html)
    with open(os.path.join(evidence_dir, "public-index.txt"), "w", encoding="utf-8") as f:
        f.write(result.public_index_text)
    with open(os.path.join(evidence_dir, "internal.html"), "w", encoding="utf-8") as f:
        f.write(result.internal.html)
    with open(os.path.join(evidence_dir, "internal-index.txt"), "w", encoding="utf-8") as f:
        f.write(result.internal.index_text)

    report = {
        "source_sha256": result.internal.source_sha256,
        "document_xml_sha256": result.internal.document_xml_sha256,
        "decisions": result.report.decisions,
        "revisions": [
            {
                "revision_id": record.revision_id,
                "tag": record.tag,
                "scope": record.scope,
                "family": record.family,
                "location": record.location,
                "author": record.author,
                "decision": record.decision,
                "action": record.action,
            }
            for record in result.report.revisions
        ],
        "image_references": [
            {
                "relationship_id": ref.relationship_id,
                "relationship_target": ref.relationship_target,
                "media_path": ref.media_path,
                "family": ref.family,
                "visible_in_public": ref.visible_in_public,
                "media_sha256": ref.media_sha256,
            }
            for ref in result.report.image_references
        ],
        "public_image_callbacks": [
            {
                "alt_text": call.alt_text,
                "content_type": call.content_type,
                "sha256": call.sha256,
                "size": call.size,
            }
            for call in result.image_calls
        ],
        "platform_link_callbacks": link_log,
        "internal_image_callbacks": [
            {
                "alt_text": call.alt_text,
                "content_type": call.content_type,
                "sha256": call.sha256,
                "size": call.size,
            }
            for call in result.internal.image_calls
        ],
        "checks": [
            {"name": name, "passed": ok, "detail": detail}
            for name, ok, detail in checks
        ],
    }
    with open(os.path.join(evidence_dir, "revision-report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    with open(os.path.join(evidence_dir, "checks.txt"), "w", encoding="utf-8") as f:
        for name, ok, detail in checks:
            f.write("{0} {1}{2}\n".format(
                "PASS" if ok else "FAIL", name,
                (" -- " + detail) if (detail and not ok) else "",
            ))
    return assets_dir


def main():
    checks = CheckCollector()
    scenario = build_revision_scenario()

    evidence_dir = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                                "revision-publication-evidence")
    if os.path.exists(evidence_dir):
        for root, dirs, files in os.walk(evidence_dir):
            for name in files:
                os.remove(os.path.join(root, name))
    else:
        os.makedirs(evidence_dir)

    print("Revision publication acceptance check")
    print("Repo root: {0}".format(REPO_ROOT))
    print("Evidence directory: {0}".format(evidence_dir))
    print("Scenario DOCX: {0} bytes, shared.png sha256={1}".format(
        len(scenario.docx_bytes), scenario.shared_sha256[:16]))
    print("Secret image sha256={0}".format(scenario.secret_sha256[:16]))
    print("Decisions:")
    for revision_id, decision in scenario.decisions.items():
        print("  {0:32s} -> {1}".format(revision_id, decision))

    link_log = []
    assets_dir = os.path.join(evidence_dir, "assets")
    os.makedirs(assets_dir, exist_ok=True)
    converter = make_platform_image_converter(link_log, asset_dir=assets_dir)
    result = publish_revision_view(
        io.BytesIO(scenario.docx_bytes),
        scenario.decisions,
        convert_image=converter,
    )

    # ------------------------------------------------------------------
    checks.section("Revision resolution plan")
    for record in result.report.revisions:
        print("  {0:32s} {1:15s} {2:6s} {3:8s} -> {4}".format(
            record.revision_id or "<missing-id>",
            record.scope,
            record.family,
            record.decision or "<none>",
            record.action,
        ))
    checks.check(
        "all seven scenario revisions resolved with no unresolved ids",
        len(result.report.revisions) == 7 and not result.report.unresolved,
        "records={0} unresolved={1}".format(
            len(result.report.revisions),
            [r.revision_id for r in result.report.unresolved],
        ),
    )

    # ------------------------------------------------------------------
    checks.section("Exit 1: public HTML leakage assertions")
    html = result.public_html
    html_held_terms = [
        HELD_INLINE_TEXT, HELD_ROW_TEXT, SECRET_IMAGE_ALT,
        PENDING_SHARED_IMAGE_ALT, "GAMMA-HELD-INLINE-003",
        "EPSILON-HELD-ROW-005", "SECRET-IMAGE-ALT-009",
        scenario.secret_sha256[:16],
    ]
    for term in html_held_terms:
        checks.check(
            "HTML excludes held material: {0}".format(term[:48]),
            term not in html,
            "term still present in public HTML",
        )

    html_public_terms = [
        OPEN_TEXT, APPROVED_INSERT_TEXT, APPROVED_IMAGE_ALT,
        TABLE_OPEN_TEXT, RESTORED_DELETION_TEXT, AFTER_DELETION_TEXT,
        "ALPHA-OPEN-001", "BETA-APPROVED-INSERT-002",
        "DELTA-TABLE-OPEN-004", "ZETA-RESTORED-DELETION-006",
        "ETA-AFTER-DELETION-007",
    ]
    for term in html_public_terms:
        checks.check(
            "HTML keeps approved/ordinary/restored material: {0}".format(term[:48]),
            term in html,
            "expected term missing from public HTML",
        )

    checks.check(
        "rejected deletion is restored as a standalone paragraph before the next paragraph",
        "<p>{0}</p><p>{1}</p>".format(RESTORED_DELETION_TEXT, AFTER_DELETION_TEXT) in html,
        "restored deletion paragraph boundary not preserved",
    )
    checks.check(
        "pending wrapped table row removed; ordinary row is the only <tr>",
        html.count("<tr>") == 1
        and "<table><tr><td><p>{0}</p></td></tr></table>".format(TABLE_OPEN_TEXT) in html,
        "table structure: {0}".format(html[html.find("<table>"):html.find("</table>") + 8]),
    )
    checks.check(
        "public HTML references exactly one image (the approved shared image)",
        html.count("<img") == 1 and scenario.shared_sha256[:16] in html,
        "img count={0}".format(html.count("<img")),
    )
    checks.check(
        "secret image derived link never appears in public HTML",
        scenario.secret_sha256[:16] not in html,
        "secret digest prefix found in HTML",
    )

    # ------------------------------------------------------------------
    checks.section("Exit 2: actual full-text index material")
    index_text = result.public_index_text
    index_held_terms = [
        HELD_INLINE_TEXT, HELD_ROW_TEXT, SECRET_IMAGE_ALT,
        PENDING_SHARED_IMAGE_ALT, "GAMMA-HELD-INLINE-003",
        "EPSILON-HELD-ROW-005",
    ]
    for term in index_held_terms:
        checks.check(
            "Index excludes held material: {0}".format(term[:48]),
            term not in index_text,
            "term still present in index material",
        )

    index_public_terms = [
        OPEN_TEXT, APPROVED_INSERT_TEXT, TABLE_OPEN_TEXT,
        RESTORED_DELETION_TEXT, AFTER_DELETION_TEXT,
        "ALPHA-OPEN-001", "BETA-APPROVED-INSERT-002",
        "DELTA-TABLE-OPEN-004", "ZETA-RESTORED-DELETION-006",
        "ETA-AFTER-DELETION-007",
    ]
    for term in index_public_terms:
        checks.check(
            "Index keeps public material: {0}".format(term[:48]),
            term in index_text,
            "expected term missing from index material",
        )
    checks.check(
        "index preserves restored-deletion / following-paragraph boundary",
        "{0}\n\n{1}".format(RESTORED_DELETION_TEXT, AFTER_DELETION_TEXT) in index_text,
        "paragraph adjacency not found in raw index",
    )
    fresh_index = mammoth.extract_raw_text(io.BytesIO(result.public_docx)).value
    checks.check(
        "index feed is exactly Mammoth raw_text output of the public DOCX",
        fresh_index == index_text,
        "pipeline index differs from direct extract_raw_text",
    )

    # ------------------------------------------------------------------
    checks.section("Exit 3: image callbacks and derived links")
    callback_hashes = [call.sha256 for call in result.image_calls]
    checks.check(
        "public image callback fired exactly once",
        len(result.image_calls) == 1,
        "callbacks={0}".format([c.alt_text for c in result.image_calls]),
    )
    checks.check(
        "the single callback opens the shared image bytes (approved reference)",
        callback_hashes == [scenario.shared_sha256],
        "hashes={0}".format(callback_hashes),
    )
    checks.check(
        "secret-only image is never opened by a public callback",
        scenario.secret_sha256 not in callback_hashes,
        "secret image hash present in callbacks",
    )
    checks.check(
        "platform derived-link callback log has exactly the shared image",
        len(link_log) == 1 and link_log[0]["sha256"] == scenario.shared_sha256,
        "link log={0}".format(link_log),
    )
    shared_src = link_log[0]["derived_src"] if link_log else None
    checks.check(
        "derived shared-image link is embedded in public HTML",
        shared_src is not None and shared_src in html,
        "src={0}".format(shared_src),
    )
    checks.check(
        "no derived link for the secret image exists or is embedded",
        all(entry["sha256"] != scenario.secret_sha256 for entry in link_log)
        and scenario.secret_sha256[:16] not in html,
        "secret link leaked",
    )

    checks.section("Effective relationships / shared-image safety")
    refs_by_id = {ref.relationship_id: ref for ref in result.report.image_references}
    checks.check(
        "shared media resolves from both relationships and only the approved one is visible",
        refs_by_id["rIdSharedApproved"].media_path == "word/media/shared.png"
        and refs_by_id["rIdSharedApproved"].visible_in_public is True
        and refs_by_id["rIdSharedPending"].media_path == "word/media/shared.png"
        and refs_by_id["rIdSharedPending"].visible_in_public is False,
        "reference visibility map={0}".format(
            {k: v.visible_in_public for k, v in refs_by_id.items()}
        ),
    )
    checks.check(
        "secret relationship is recorded but not visible publicly",
        refs_by_id["rIdSecretImg"].visible_in_public is False
        and refs_by_id["rIdSecretImg"].media_path == "word/media/secret-only.png",
        "",
    )
    public_zip = zipfile.ZipFile(io.BytesIO(result.public_docx))
    original_zip = zipfile.ZipFile(io.BytesIO(scenario.docx_bytes))
    checks.check(
        "shared and secret media parts remain byte-identical in the public package",
        public_zip.read("word/media/shared.png") == scenario.shared_png
        and public_zip.read("word/media/secret-only.png") == scenario.secret_png,
        "media bytes changed",
    )

    # ------------------------------------------------------------------
    checks.section("Identity guard: unknown revision cannot auto-publish")
    blocked = False
    try:
        publish_revision_view(
            io.BytesIO(build_anonymous_revision_docx()), DECISIONS
        )
    except UnknownRevisionIdentityError as error:
        blocked = len(error.unresolved) == 1 and error.unresolved[0].revision_id is None
        print("  blocked anonymous revision: {0}".format(error))
    checks.check(
        "anonymous revision (no w:id) raises UnknownRevisionIdentityError",
        blocked,
        "anonymous document was published automatically",
    )
    undecided_decisions = {
        rid: decision for rid, decision in DECISIONS.items()
        if rid != "rev-text-pending"
    }
    blocked_undecided = False
    try:
        publish_revision_view(io.BytesIO(scenario.docx_bytes), undecided_decisions)
    except UnknownRevisionIdentityError as error:
        blocked_undecided = any(
            record.revision_id == "rev-text-pending" for record in error.unresolved
        )
    checks.check(
        "revision with an id but no decision blocks publication",
        blocked_undecided,
        "undecided revision was published",
    )
    safe_preview = publish_revision_view(
        io.BytesIO(build_anonymous_revision_docx()), DECISIONS,
        strict_identity=False,
    )
    checks.check(
        "non-strict safe preview withholds unidentified content from HTML and index",
        UNKNOWN_IDENTITY_TEXT not in safe_preview.public_html
        and UNKNOWN_IDENTITY_TEXT not in safe_preview.public_index_text,
        "unidentified text visible in safe preview",
    )

    # ------------------------------------------------------------------
    checks.section("Internal integrity comparison")
    checks.check(
        "internal source hash matches the synthetic DOCX bytes",
        result.internal.source_sha256 == hashlib.sha256(scenario.docx_bytes).hexdigest(),
        "source sha mismatch",
    )
    baseline_html = mammoth.convert_to_html(io.BytesIO(scenario.docx_bytes)).value
    baseline_index = mammoth.extract_raw_text(io.BytesIO(scenario.docx_bytes)).value
    checks.check(
        "retained internal HTML equals an independent baseline Mammoth conversion",
        result.internal.html == baseline_html,
        "internal HTML drifted from baseline",
    )
    checks.check(
        "retained internal index equals independent baseline raw_text extraction",
        result.internal.index_text == baseline_index,
        "internal index drifted from baseline",
    )
    for term in (HELD_INLINE_TEXT, HELD_ROW_TEXT, SECRET_IMAGE_ALT,
                 PENDING_SHARED_IMAGE_ALT, APPROVED_IMAGE_ALT):
        checks.check(
            "internal baseline HTML still retains revision material: {0}".format(term[:40]),
            term in result.internal.html,
            "internal HTML lost {0}".format(term),
        )
    internal_hashes = sorted(call.sha256 for call in result.internal.image_calls)
    checks.check(
        "internal image callbacks retain all three references (shared twice, secret once)",
        internal_hashes == sorted([
            scenario.shared_sha256, scenario.shared_sha256, scenario.secret_sha256,
        ]),
        "internal callback hashes={0}".format(internal_hashes),
    )
    original_document_xml = original_zip.read("word/document.xml").decode("utf-8")
    checks.check(
        "original document.xml retains every revision id and the rejected deletion markup",
        all('w:id="{0}"'.format(rid) in original_document_xml for rid in DECISIONS)
        and RESTORED_DELETION_TEXT in original_document_xml
        and "<w:delText" in original_document_xml,
        "original revision XML was modified",
    )
    checks.check(
        "public package changes only word/document.xml; all other parts are identical",
        set(original_zip.namelist()) == set(public_zip.namelist())
        and [
            name for name in original_zip.namelist()
            if original_zip.read(name) != public_zip.read(name)
        ] == ["word/document.xml"],
        "unexpected package entries changed",
    )

    assets_dir = write_evidence(evidence_dir, result, link_log, scenario, checks.checks)

    # ------------------------------------------------------------------
    passed, failed = checks.counts()
    print()
    print("=" * 78)
    print("ACCEPTANCE SUMMARY: {0} passed, {1} failed".format(passed, failed))
    print("Evidence bundle: {0}".format(evidence_dir))
    print("Derived image assets written to: {0}".format(assets_dir))
    print("=" * 78)
    return 0 if checks.passed else 1


if __name__ == "__main__":
    sys.exit(main())
