"""Locally re-runnable switchover drill for Mammoth style-map releases.

A release candidate combines three things:
  * the DOCX with the site map embedded via ``mammoth.embed_style_map``
  * the caller-supplied preview map passed to ``mammoth.convert_to_html``
  * the preview HTML converted from that exact combination

The same style name can match different rules in the two maps (the caller's
map wins, because Mammoth tries the explicit map before the embedded one),
so every candidate also records a manifest of the mapping actually adopted.

The pipeline runs in stages (embed -> read -> convert -> manifest).  If ZIP
re-reading or conversion is interrupted after embedding succeeded, the
candidate keeps its failure stage on disk and the previously approved
combination stays public and can still be regenerated.  Switching on embed
success alone would publish a combination whose outputs do not line up.

Run with:  .venv/bin/python drills/switchover_drill.py [--keep DIR]
"""

import argparse
import collections
import json
import re
import shutil
import sys
import zipfile
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import mammoth

STAGES = ("embed", "read", "convert", "manifest")

# The source document has two paragraph styles; each paragraph's text is
# used to find the actual HTML element it turned into.
PARAGRAPHS = (
    ("Alpha", "First paragraph"),
    ("Beta", "Second paragraph"),
)

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

CONTENT_TYPES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>
"""

PACKAGE_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""

DOCUMENT_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>
"""

STYLES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="{ns}">
  <w:style w:type="paragraph" w:styleId="Alpha"><w:name w:val="Alpha"/></w:style>
  <w:style w:type="paragraph" w:styleId="Beta"><w:name w:val="Beta"/></w:style>
</w:styles>
""".format(ns=W_NS)

DOCUMENT_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="{ns}"><w:body>
  <w:p><w:pPr><w:pStyle w:val="Alpha"/></w:pPr><w:r><w:t>First paragraph</w:t></w:r></w:p>
  <w:p><w:pPr><w:pStyle w:val="Beta"/></w:pPr><w:r><w:t>Second paragraph</w:t></w:r></w:p>
</w:body></w:document>
""".format(ns=W_NS)


def build_source_docx(path):
    """Create the shared source DOCX with the two paragraph styles."""
    with zipfile.ZipFile(str(path), "w") as docx:
        docx.writestr("[Content_Types].xml", CONTENT_TYPES_XML)
        docx.writestr("_rels/.rels", PACKAGE_RELS_XML)
        docx.writestr("word/_rels/document.xml.rels", DOCUMENT_RELS_XML)
        docx.writestr("word/styles.xml", STYLES_XML)
        docx.writestr("word/document.xml", DOCUMENT_XML)


def _replace_zip_entry(path, entry, data):
    with zipfile.ZipFile(str(path), "r") as source:
        items = {name: source.read(name) for name in source.namelist()}
    items[entry] = data
    with zipfile.ZipFile(str(path), "w") as destination:
        for name, content in items.items():
            destination.writestr(name, content)


class StageFailure(Exception):
    def __init__(self, stage, cause):
        super().__init__("{0}: {1}".format(stage, cause))
        self.stage = stage
        self.cause = cause


# --- mapping adoption -----------------------------------------------------

_RULE_RE = re.compile(r"^p\[style-name='(?P<name>[^']+)'\]\s*=>\s*(?P<path>\S*)")


def _paragraph_rules(style_map_text):
    """First-rule-wins view of a style map, keyed by paragraph style name."""
    rules = {}
    for line in style_map_text.splitlines():
        match = _RULE_RE.match(line.strip())
        if match and match.group("name") not in rules:
            rules[match.group("name")] = match.group("path")
    return rules


def adopted_mappings(site_map_text, preview_map_text):
    """Resolve which mapping each paragraph style actually ends up with.

    Mammoth tries the caller's explicit style map before the embedded one,
    so a style named in both places follows the caller's preview map.
    """
    caller_rules = _paragraph_rules(preview_map_text)
    embedded_rules = _paragraph_rules(site_map_text)
    adopted = {}
    for style_name, _text in PARAGRAPHS:
        if style_name in caller_rules:
            adopted[style_name] = (caller_rules[style_name], "caller-preview-map")
        elif style_name in embedded_rules:
            adopted[style_name] = (embedded_rules[style_name], "embedded-site-map")
        else:
            adopted[style_name] = ("p", "default-style-map")
    return adopted


class _ElementTextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self._stack = []
        self.elements_by_text = {}

    def handle_starttag(self, tag, attrs):
        self._stack.append(tag)

    def handle_endtag(self, tag):
        if self._stack:
            self._stack.pop()

    def handle_data(self, data):
        text = data.strip()
        if text and self._stack:
            self.elements_by_text[text] = self._stack[-1]


def actual_elements(preview_html):
    parser = _ElementTextParser()
    parser.feed(preview_html)
    return parser.elements_by_text


def build_manifest(release_id, site_map_text, preview_map_text, preview_html, messages):
    elements = actual_elements(preview_html)
    adopted = adopted_mappings(site_map_text, preview_map_text)
    styles = []
    for style_name, text in PARAGRAPHS:
        html_path, source = adopted[style_name]
        styles.append({
            "style_name": style_name,
            "adopted_html_path": html_path,
            "mapping_source": source,
            "actual_element": elements.get(text),
        })
    return {
        "release_id": release_id,
        "styles": styles,
        "conversion_messages": [str(message) for message in messages],
    }


# --- release store ---------------------------------------------------------

def _release_dir(store, release_id):
    return Path(store) / "releases" / release_id


def _write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run_candidate(store, source_docx, release_id, site_map_text, preview_map_text, fault=None):
    """Run one candidate through the pipeline, persisting each stage.

    Returns the stage record.  Whatever stage the candidate reached stays
    on disk, so an interrupted candidate is inspectable afterwards.
    """
    release_dir = _release_dir(store, release_id)
    release_dir.mkdir(parents=True)
    _write_json(release_dir / "combo.json", {
        "release_id": release_id,
        "site_map": site_map_text,
        "preview_map": preview_map_text,
    })
    stages = {stage: "not-run" for stage in STAGES}
    embedded_docx = release_dir / "embedded.docx"

    def record(stage, status):
        stages[stage] = status
        _write_json(release_dir / "stages.json", stages)

    try:
        # Stage 1: embed the site map into a copy of the source document.
        shutil.copyfile(str(source_docx), str(embedded_docx))
        with open(str(embedded_docx), "r+b") as fileobj:
            mammoth.embed_style_map(fileobj, site_map_text)
            fileobj.truncate()
        record("embed", "ok")
        if fault == "corrupt-zip":
            with open(str(embedded_docx), "r+b") as fileobj:
                fileobj.truncate(64)

        # Stage 2: re-open the ZIP and read the embedded map back.
        try:
            with open(str(embedded_docx), "rb") as fileobj:
                reread_map = mammoth.read_style_map(fileobj)
        except Exception as error:
            raise StageFailure("read", error)
        if reread_map != site_map_text:
            raise StageFailure("read", "embedded map does not round-trip")
        (release_dir / "embedded-style-map.txt").write_text(reread_map, encoding="utf-8")
        record("read", "ok")
        if fault == "corrupt-document-xml":
            _replace_zip_entry(embedded_docx, "word/document.xml", b"<w:document><w:body>")

        # Stage 3: convert the combination with the caller's preview map.
        try:
            with open(str(embedded_docx), "rb") as fileobj:
                result = mammoth.convert_to_html(fileobj, style_map=preview_map_text)
        except Exception as error:
            raise StageFailure("convert", error)
        (release_dir / "preview.html").write_text(result.value, encoding="utf-8")
        record("convert", "ok")

        # Stage 4: record the mapping actually adopted by this combination.
        manifest = build_manifest(
            release_id, site_map_text, preview_map_text, result.value, result.messages)
        _write_json(release_dir / "manifest.json", manifest)
        record("manifest", "ok")
    except StageFailure as failure:
        record(failure.stage, "failed: {0}: {1}".format(
            type(failure.cause).__name__, failure.cause))

    return stages


def approve(store, release_id):
    """Switch the public version, but only for a fully completed candidate."""
    stages = _read_json(_release_dir(store, release_id) / "stages.json")
    if all(stages[stage] == "ok" for stage in STAGES):
        _write_json(Path(store) / "public.json", {"release_id": release_id})
        return True
    return False


def public_release(store):
    public_path = Path(store) / "public.json"
    if public_path.exists():
        return _read_json(public_path)["release_id"]
    return None


def regenerate(store, release_id):
    """Re-open a stored archive and regenerate its outputs from scratch."""
    release_dir = _release_dir(store, release_id)
    combo = _read_json(release_dir / "combo.json")
    embedded_docx = release_dir / "embedded.docx"

    try:
        with open(str(embedded_docx), "rb") as fileobj:
            reread_map = mammoth.read_style_map(fileobj)
    except Exception as error:
        raise StageFailure("read", error)

    try:
        with open(str(embedded_docx), "rb") as fileobj:
            result = mammoth.convert_to_html(fileobj, style_map=combo["preview_map"])
    except Exception as error:
        raise StageFailure("convert", error)

    return {
        "embedded_style_map": reread_map,
        "preview_html": result.value,
        "manifest": build_manifest(
            release_id, combo["site_map"], combo["preview_map"],
            result.value, result.messages),
    }


def stored_outputs(store, release_id):
    release_dir = _release_dir(store, release_id)
    outputs = {}
    for name in ("embedded-style-map.txt", "preview.html", "manifest.json"):
        path = release_dir / name
        outputs[name] = path.read_text(encoding="utf-8") if path.exists() else None
    return outputs


# --- the drill --------------------------------------------------------------

SITE_MAP_V1 = "p[style-name='Alpha'] => h1:fresh\np[style-name='Beta'] => blockquote:fresh\n"
PREVIEW_MAP_V1 = "p[style-name='Alpha'] => h2:fresh\n"

SITE_MAP_V2 = "p[style-name='Alpha'] => h3:fresh\np[style-name='Beta'] => aside:fresh\n"
PREVIEW_MAP_V2 = "p[style-name='Alpha'] => h4:fresh\n"

Check = collections.namedtuple("Check", ["name", "ok", "detail"])


def run_drill(store):
    store = Path(store)
    if store.exists():
        shutil.rmtree(str(store))
    (store / "releases").mkdir(parents=True)
    source_docx = store / "source.docx"
    build_source_docx(source_docx)

    checks = []

    def check(name, ok, detail=""):
        checks.append(Check(name, bool(ok), detail))

    # r1: a complete candidate that becomes the approved combination.
    r1_stages = run_candidate(store, source_docx, "r1", SITE_MAP_V1, PREVIEW_MAP_V1)
    check("r1 completes every stage", all(r1_stages[s] == "ok" for s in STAGES),
          json.dumps(r1_stages))
    check("r1 is approved and public", approve(store, "r1") and public_release(store) == "r1")

    r1_manifest = _read_json(_release_dir(store, "r1") / "manifest.json")
    sources = {s["style_name"]: s["mapping_source"] for s in r1_manifest["styles"]}
    elements = {s["style_name"]: s["actual_element"] for s in r1_manifest["styles"]}
    check("r1 manifest records caller map winning the shared style name",
          sources.get("Alpha") == "caller-preview-map", json.dumps(sources))
    check("r1 manifest records embedded map supplying the other style",
          sources.get("Beta") == "embedded-site-map", json.dumps(sources))
    check("r1 actual elements follow the adopted mappings",
          elements.get("Alpha") == "h2" and elements.get("Beta") == "blockquote",
          json.dumps(elements))

    # r2: embedding succeeds, then the ZIP cannot be re-read.
    r2_stages = run_candidate(
        store, source_docx, "r2", SITE_MAP_V2, PREVIEW_MAP_V2, fault="corrupt-zip")
    check("r2 keeps its failure stage (read)",
          r2_stages["embed"] == "ok" and r2_stages["read"].startswith("failed")
          and r2_stages["convert"] == "not-run", json.dumps(r2_stages))
    check("r2 cannot be approved", not approve(store, "r2"))

    # r3: embedding and re-reading succeed, then conversion is interrupted.
    r3_stages = run_candidate(
        store, source_docx, "r3", SITE_MAP_V2, PREVIEW_MAP_V2, fault="corrupt-document-xml")
    check("r3 keeps its failure stage (convert)",
          r3_stages["embed"] == "ok" and r3_stages["read"] == "ok"
          and r3_stages["convert"].startswith("failed"), json.dumps(r3_stages))
    check("r3 cannot be approved", not approve(store, "r3"))

    # The public version is still the previously approved combination.
    check("public version stays on r1 after failed candidates",
          public_release(store) == "r1", public_release(store))

    # Switching on embed success alone would have picked r3.
    naive_pick = None
    for release_id in ("r1", "r2", "r3"):
        stages = _read_json(_release_dir(store, release_id) / "stages.json")
        if stages["embed"] == "ok":
            naive_pick = release_id
    naive_outputs = stored_outputs(store, naive_pick)
    missing = [name for name, content in naive_outputs.items() if content is None]
    check("embed-success-only switching would pick an incomplete candidate",
          naive_pick == "r3" and naive_pick != public_release(store), naive_pick)
    check("at least one output does not line up under the naive switch",
          len(missing) >= 1, "missing: {0}".format(", ".join(missing)))

    # Re-open the old approved archive: everything regenerates identically.
    r1_regen = regenerate(store, "r1")
    r1_stored = stored_outputs(store, "r1")
    check("approved combination regenerates the same embedded map",
          r1_regen["embedded_style_map"] == r1_stored["embedded-style-map.txt"])
    check("approved combination regenerates the same preview",
          r1_regen["preview_html"] == r1_stored["preview.html"])
    check("approved combination regenerates the same manifest",
          r1_regen["manifest"] == json.loads(r1_stored["manifest.json"]))

    # Re-open the failed candidates: regeneration stops at the recorded stage.
    for release_id, expected_stage in (("r2", "read"), ("r3", "convert")):
        try:
            regenerate(store, release_id)
            failed_at = None
        except StageFailure as failure:
            failed_at = failure.stage
        check("{0} regeneration stops at its recorded failure stage".format(release_id),
              failed_at == expected_stage, "stopped at: {0}".format(failed_at))

    # r4: the same new combination, this time without interruption.
    r4_stages = run_candidate(store, source_docx, "r4", SITE_MAP_V2, PREVIEW_MAP_V2)
    check("r4 completes every stage", all(r4_stages[s] == "ok" for s in STAGES),
          json.dumps(r4_stages))
    check("r4 is approved and becomes public",
          approve(store, "r4") and public_release(store) == "r4")

    r4_manifest = _read_json(_release_dir(store, "r4") / "manifest.json")
    r4_sources = {s["style_name"]: s["mapping_source"] for s in r4_manifest["styles"]}
    r4_elements = {s["style_name"]: s["actual_element"] for s in r4_manifest["styles"]}
    check("r4 manifest records the new combination's mapping sources",
          r4_sources.get("Alpha") == "caller-preview-map"
          and r4_sources.get("Beta") == "embedded-site-map", json.dumps(r4_sources))
    check("r4 actual elements follow the new adopted mappings",
          r4_elements.get("Alpha") == "h4" and r4_elements.get("Beta") == "aside",
          json.dumps(r4_elements))

    r4_regen = regenerate(store, "r4")
    r4_stored = stored_outputs(store, "r4")
    check("new public combination regenerates the same preview",
          r4_regen["preview_html"] == r4_stored["preview.html"])
    check("new public combination regenerates the same manifest",
          r4_regen["manifest"] == json.loads(r4_stored["manifest.json"]))

    return checks


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_store = Path(__file__).resolve().parent / "_artifacts"
    parser.add_argument(
        "--keep", default=str(default_store), metavar="DIR",
        help="directory for drill artifacts, wiped and rebuilt each run "
             "(default: %(default)s)")
    args = parser.parse_args(argv)

    checks = run_drill(args.keep)
    failures = 0
    for check in checks:
        status = "PASS" if check.ok else "FAIL"
        line = "{0}  {1}".format(status, check.name)
        if check.detail:
            line += "  [{0}]".format(check.detail)
        print(line)
        if not check.ok:
            failures += 1
    print("\n{0} checks, {1} failed. Artifacts: {2}".format(
        len(checks), failures, Path(args.keep).resolve()))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
