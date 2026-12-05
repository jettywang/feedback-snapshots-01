import io
import textwrap
import zipfile

import mammoth
from mammoth import documents, image_audit
from mammoth.conversion import convert_document_element_to_html
from .testing import assert_equal


PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

CONTENT_TYPES = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
    <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
        <Default Extension="png" ContentType="image/png"/>
        <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
        <Default Extension="xml" ContentType="application/xml"/>
        <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
    </Types>
""")

ROOT_RELS = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
    <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
    </Relationships>
""")

# Both a:blip elements point at the same relationship ID, hence the same part.
DOCUMENT_RELS = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
    <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/>
    </Relationships>
""")

DOCUMENT_XML_TEMPLATE = textwrap.dedent("""\
    <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
    <w:document xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"
        xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
        xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
        xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"
        xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
      <w:body>
        {paragraphs}
        <w:sectPr/>
      </w:body>
    </w:document>
""")

IMAGE_PARAGRAPH = textwrap.dedent("""\
    <w:p><w:r><w:drawing><wp:inline>
      <wp:docPr id="{doc_pr_id}" name="Picture {doc_pr_id}"/>
      <a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <pic:pic><pic:blipFill><a:blip r:embed="rId5"/></pic:blipFill></pic:pic>
      </a:graphicData></a:graphic>
    </wp:inline></w:drawing></w:r></w:p>
""")


def _two_reference_docx():
    document_xml = DOCUMENT_XML_TEMPLATE.format(
        paragraphs=IMAGE_PARAGRAPH.format(doc_pr_id=1) + IMAGE_PARAGRAPH.format(doc_pr_id=2),
    )
    return _create_zip({
        "[Content_Types].xml": CONTENT_TYPES,
        "_rels/.rels": ROOT_RELS,
        "word/document.xml": document_xml,
        "word/_rels/document.xml.rels": DOCUMENT_RELS,
        "word/media/image1.png": PNG_BYTES,
    })


def _create_zip(files):
    fileobj = io.BytesIO()
    zip_file = zipfile.ZipFile(fileobj, "w")
    try:
        for name, contents in files.items():
            zip_file.writestr(name, contents)
    finally:
        zip_file.close()
    fileobj.seek(0)
    return fileobj


def _read_document(fileobj):
    return mammoth.docx.read(fileobj=io.BytesIO(fileobj.getvalue())).value


def test_each_reference_gets_its_own_result_keyed_to_original_reference():
    document = _read_document(_two_reference_docx())
    auditor = image_audit.ImageAuditor()

    convert_document_element_to_html(document, image_auditor=auditor)

    results = auditor.results()
    assert_equal(2, len(results))
    assert_equal([0, 1], [result.reference.index for result in results])
    for result in results:
        assert_equal("rId5", result.reference.relationship_id)
        assert_equal("embed", result.reference.relationship_type)
        assert_equal("word/media/image1.png", result.reference.target)
        assert_equal("image/png", result.content_type)


def test_same_image_is_physically_read_once_but_each_reference_keeps_its_own_output():
    document = _read_document(_two_reference_docx())
    auditor = image_audit.ImageAuditor()

    result = convert_document_element_to_html(document, image_auditor=auditor)

    # The packaged part is fetched a single time even though it is referenced twice.
    assert_equal(1, auditor.physical_read_count)
    audit_results = auditor.results()
    assert_equal(True, audit_results[0].physically_read)
    assert_equal(False, audit_results[1].physically_read)
    assert_equal(1, audit_results[0].physical_read_count)
    assert_equal(1, audit_results[1].physical_read_count)

    # Both references still receive the bytes; the second one reuses the fetch.
    assert_equal(True, audit_results[0].fetched)
    assert_equal(True, audit_results[1].fetched)
    assert_equal(image_audit.FETCH_SOURCE_SOURCE, audit_results[0].fetch_source)
    assert_equal(image_audit.FETCH_SOURCE_CACHE, audit_results[1].fetch_source)

    # Each reference nevertheless produces its own output node and is published.
    for audit_result in audit_results:
        assert_equal(image_audit.STAGE_CONVERTED, audit_result.stage)
        assert_equal(1, audit_result.output_node_count)
        assert_equal(True, audit_result.published)
    assert_equal(2, result.value.count("<img"))


def test_failure_after_reading_records_failed_stage_without_erasing_fetch_evidence():
    document = _read_document(_two_reference_docx())
    auditor = image_audit.ImageAuditor()
    physical_reads = {"count": 0}

    @mammoth.images.img_element
    def convert_image(image):
        # Reading the bytes happens before the controlled output failure, so the
        # reviewer can prove the source image really was fetched.
        with image.open() as image_bytes:
            assert_equal(PNG_BYTES, image_bytes.read())
            physical_reads["count"] += 1
        if image.reference.index == 1:
            raise RuntimeError("controlled output failure")
        return {"src": "ok.png"}

    result = convert_document_element_to_html(
        document,
        convert_image=convert_image,
        image_auditor=auditor,
    )

    audit_results = auditor.results()

    # The bytes were read twice by the converter (once per reference), but the
    # underlying part was only physically fetched once thanks to reuse.
    assert_equal(2, physical_reads["count"])
    assert_equal(1, auditor.physical_read_count)

    first, second = audit_results
    assert_equal(image_audit.STAGE_CONVERTED, first.stage)
    assert_equal(True, first.published)
    assert_equal(1, first.output_node_count)

    assert_equal(image_audit.STAGE_FAILED, second.stage)
    assert_equal(False, second.published)
    assert_equal("RuntimeError", type(second.error).__name__)
    # The failed reference had still received the bytes (from the shared fetch),
    # proving the source image really was read before the output-stage failure.
    assert_equal(True, second.fetched)
    assert_equal(image_audit.FETCH_SOURCE_CACHE, second.fetch_source)
    assert_equal(1, second.physical_read_count)

    # Only the healthy reference reaches the public finished document.
    assert_equal(1, result.value.count("<img"))
    assert result.value.count("ok.png") == 1
    assert any("Image conversion failed for reference #1" in message.message
               for message in result.messages)


def test_next_conversion_without_failing_converter_processes_both_references_normally():
    auditor = image_audit.ImageAuditor()
    result = convert_document_element_to_html(
        _read_document(_two_reference_docx()),
        image_auditor=auditor,
    )

    assert_equal(2, result.value.count("<img"))
    assert_equal([], result.messages)
    for audit_result in auditor.results():
        assert_equal(image_audit.STAGE_CONVERTED, audit_result.stage)
        assert_equal(True, audit_result.published)
        assert_equal(None, audit_result.error)


def test_disabling_reuse_forces_a_physical_read_for_every_reference():
    document = _read_document(_two_reference_docx())
    auditor = image_audit.ImageAuditor(reuse_fetched=False)

    convert_document_element_to_html(document, image_auditor=auditor)

    assert_equal(2, auditor.physical_read_count)
    audit_results = auditor.results()
    assert_equal(True, audit_results[0].physically_read)
    assert_equal(True, audit_results[1].physically_read)
    assert_equal(1, audit_results[0].physical_read_count)
    assert_equal(2, audit_results[1].physical_read_count)
    for audit_result in audit_results:
        assert_equal(True, audit_result.fetched)
        assert_equal(image_audit.FETCH_SOURCE_SOURCE, audit_result.fetch_source)


def test_document_without_auditor_keeps_original_behaviour_when_converter_raises():
    image = documents.image(
        alt_text=None,
        content_type="image/png",
        open=lambda: io.BytesIO(PNG_BYTES),
    )

    def convert_image(_image):
        raise RuntimeError("boom")

    try:
        convert_document_element_to_html(image, convert_image=convert_image)
    except RuntimeError as error:
        assert_equal("boom", str(error))
    else:
        raise AssertionError("expected the converter error to propagate without an auditor")
