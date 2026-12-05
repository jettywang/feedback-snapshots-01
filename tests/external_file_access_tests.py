# coding=utf-8
"""Isolated, offline regressions for trusted-batch external image access.

Two synthetic DOCX files live in separate temporary roots, each pointing at an
external image that sits next to it on disk. The approved document opts in with
``external_file_access=True`` and parks inside its image callback, while a
normal upload in the same process keeps Mammoth's default restriction. The
ordering of the two conversions is swapped to prove neither result depends on
what happened earlier in the process.

Nothing here touches the network: images are referenced by relative path and a
guard fails the test if a URL would ever be opened.
"""

from __future__ import unicode_literals

import base64
import os
import struct
import tempfile
import threading
import zipfile
import zlib

import mammoth
from mammoth import results
from mammoth.docx import files as external_files

from .testing import assert_equal


_IMAGE_RELATIONSHIP = (
    '<Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
    'Target="{image_name}" TargetMode="External"/>'
)

_DOCUMENT_XML = """\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document
    xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
    xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
    xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
  <w:body>
    <w:p>
      <w:r>
        <w:drawing>
          <wp:inline>
            <wp:docPr id="1" name="Picture"/>
            <a:graphic>
              <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
                <pic:pic>
                  <pic:blipFill>
                    <a:blip r:link="rId1"/>
                  </pic:blipFill>
                </pic:pic>
              </a:graphicData>
            </a:graphic>
          </wp:inline>
        </w:drawing>
      </w:r>
    </w:p>
  </w:body>
</w:document>
"""

_CONTENT_TYPES_XML = """\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="png" ContentType="image/png"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
</Types>
"""

_PACKAGE_RELATIONSHIPS_XML = """\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1"
    Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    Target="word/document.xml"/>
</Relationships>
"""

_DOCUMENT_RELATIONSHIPS_XML = """\
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  {image_relationship}
</Relationships>
"""


def _write_minimal_png(path, rgb):
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(
            ">I", zlib.crc32(body) & 0xffffffff)

    signature = b"\x89PNG\r\n\x1a\n"
    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    scanline = b"\x00" + bytes(rgb)
    with open(path, "wb") as fileobj:
        fileobj.write(signature)
        fileobj.write(chunk(b"IHDR", header))
        fileobj.write(chunk(b"IDAT", zlib.compress(scanline)))
        fileobj.write(chunk(b"IEND", b""))


def _write_external_image_docx(path, image_name):
    relationships = _DOCUMENT_RELATIONSHIPS_XML.format(
        image_relationship=_IMAGE_RELATIONSHIP.format(image_name=image_name))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", _CONTENT_TYPES_XML)
        archive.writestr("_rels/.rels", _PACKAGE_RELATIONSHIPS_XML)
        archive.writestr("word/document.xml", _DOCUMENT_XML)
        archive.writestr("word/_rels/document.xml.rels", relationships)


def _create_workspace():
    """Build two isolated roots, each with its own DOCX and sidecar image."""
    temporary_root = tempfile.mkdtemp()
    approved_root = os.path.join(temporary_root, "approved-batch")
    restricted_root = os.path.join(temporary_root, "restricted-upload")
    os.mkdir(approved_root)
    os.mkdir(restricted_root)

    approved_image_path = os.path.join(approved_root, "alpha.png")
    restricted_image_path = os.path.join(restricted_root, "beta.png")
    _write_minimal_png(approved_image_path, (200, 10, 10))
    _write_minimal_png(restricted_image_path, (10, 10, 200))

    approved_docx_path = os.path.join(approved_root, "document.docx")
    restricted_docx_path = os.path.join(restricted_root, "document.docx")
    _write_external_image_docx(approved_docx_path, "alpha.png")
    _write_external_image_docx(restricted_docx_path, "beta.png")

    with open(approved_image_path, "rb") as fileobj:
        approved_image_bytes = fileobj.read()
    with open(restricted_image_path, "rb") as fileobj:
        restricted_image_bytes = fileobj.read()

    return {
        "temporary_root": temporary_root,
        "approved_docx": approved_docx_path,
        "restricted_docx": restricted_docx_path,
        "approved_image": approved_image_path,
        "restricted_image": restricted_image_path,
        "approved_image_bytes": approved_image_bytes,
        "restricted_image_bytes": restricted_image_bytes,
    }


class _ImageCallbackRecorder(object):
    """Counts image callbacks and records the bytes each one actually read.

    When supplied with gate/arrival events the callback parks after announcing
    its arrival but before opening the image, letting another conversion run
    while the trusted-batch conversion is visibly paused.
    """

    def __init__(self, gate=None, arrival=None):
        self.callback_count = 0
        self.images = []
        self.errors = []
        self._gate = gate
        self._arrival = arrival

        @mammoth.images.img_element
        def convert_image(image):
            if self._arrival is not None:
                self._arrival.set()
            if self._gate is not None:
                self._gate.wait(5)

            self.callback_count += 1
            try:
                with image.open() as image_bytes:
                    self.images.append(image_bytes.read())
            except Exception as error:
                self.errors.append(str(error))
                raise
            return {"src": "captured-image"}

        self._convert_image = convert_image

    def __call__(self, image):
        return self._convert_image(image)


class _OpenFileRecorder(object):
    """Records real files opened by the external-image Files implementation."""

    def __init__(self):
        self.opened_paths = []
        self._builtin_open = open
        self._original_urlopen = external_files.urlopen

    def install(self):
        builtin_open = self._builtin_open
        opened_paths = self.opened_paths

        def tracked_open(path, *args, **kwargs):
            opened_paths.append(path)
            return builtin_open(path, *args, **kwargs)

        external_files.open = tracked_open
        external_files.urlopen = self._forbid_network

    def restore(self):
        # ``open`` is otherwise the builtin fallback, so drop the override;
        # ``urlopen`` is a conditionally imported name and must be reinstated.
        del external_files.open
        external_files.urlopen = self._original_urlopen

    def open_count(self, path):
        return self.opened_paths.count(path)

    def _forbid_network(self, uri):
        raise AssertionError("network access must not be used, got URI: {0}".format(uri))


def _restricted_warning(image_name):
    return results.warning(
        "could not open external image '{0}', external file access is disabled".format(
            image_name))


def _run_isolation_scenario(restricted_runs_first):
    workspace = _create_workspace()
    temporary_root = workspace["temporary_root"]
    open_recorder = _OpenFileRecorder()
    open_recorder.install()
    try:
        gate = threading.Event()
        arrival = threading.Event()
        approved_recorder = _ImageCallbackRecorder(gate=gate, arrival=arrival)
        restricted_recorder = _ImageCallbackRecorder()
        worker_errors = []

        def convert_approved():
            try:
                with open(workspace["approved_docx"], "rb") as fileobj:
                    return mammoth.convert_to_html(
                        fileobj=fileobj,
                        external_file_access=True,
                        convert_image=approved_recorder,
                    )
            except Exception as error:
                worker_errors.append(error)
                raise

        def convert_restricted():
            with open(workspace["restricted_docx"], "rb") as fileobj:
                return mammoth.convert_to_html(
                    fileobj=fileobj,
                    convert_image=restricted_recorder,
                )

        worker = threading.Thread(target=convert_approved)

        if restricted_runs_first:
            restricted_result = convert_restricted()
            assert_equal([], open_recorder.opened_paths)

            worker.start()
        else:
            worker.start()
            assert arrival.wait(5), "approved image callback was never reached"
            # Parked inside the callback: the image has not been read yet.
            assert_equal(0, approved_recorder.callback_count)
            assert_equal([], open_recorder.opened_paths)

            restricted_result = convert_restricted()

        # The default-limited upload invokes the callback once but cannot read.
        assert_equal("", restricted_result.value)
        assert_equal([_restricted_warning("beta.png")], restricted_result.messages)
        assert_equal(1, restricted_recorder.callback_count)
        assert_equal([], restricted_recorder.images)
        assert_equal(
            ["could not open external image 'beta.png', "
             "external file access is disabled"],
            restricted_recorder.errors)
        # No real file is opened while external access stays disabled.
        assert_equal([], open_recorder.opened_paths)

        if restricted_runs_first:
            assert arrival.wait(5), "approved image callback was never reached"
            assert_equal(0, approved_recorder.callback_count)
            assert_equal([], open_recorder.opened_paths)

        # Resume the parked trusted-batch conversion and wait for completion.
        gate.set()
        worker.join(5)
        assert not worker.is_alive(), "approved conversion did not finish after resume"
        assert_equal([], worker_errors)

        # The approved document reads its own sidecar image, never the other's.
        assert_equal(1, open_recorder.open_count(workspace["approved_image"]))
        assert_equal(0, open_recorder.open_count(workspace["restricted_image"]))
        assert_equal(1, approved_recorder.callback_count)
        assert_equal([workspace["approved_image_bytes"]], approved_recorder.images)
        assert_equal([], approved_recorder.errors)

        # Re-read the approved HTML from disk: its own image is embedded.
        with open(workspace["approved_docx"], "rb") as fileobj:
            approved_reread = mammoth.convert_to_html(
                fileobj=fileobj, external_file_access=True)
        expected_src = "data:image/png;base64,{0}".format(
            base64.b64encode(workspace["approved_image_bytes"]).decode("ascii"))
        assert_equal(
            '<p><img src="{0}" /></p>'.format(expected_src),
            approved_reread.value)
        assert_equal([], approved_reread.messages)

        # The restricted document still reports the default limitation and is
        # unaffected by the earlier paused or completed approved conversion.
        with open(workspace["restricted_docx"], "rb") as fileobj:
            restricted_reread = mammoth.convert_to_html(fileobj=fileobj)
        assert_equal("", restricted_reread.value)
        assert_equal(
            [_restricted_warning("beta.png")], restricted_reread.messages)
        assert_equal(0, open_recorder.open_count(workspace["restricted_image"]))
        assert_equal(2, open_recorder.open_count(workspace["approved_image"]))
    finally:
        open_recorder.restore()
        _remove_tree(temporary_root)


def _remove_tree(path):
    for root, directories, filenames in os.walk(path, topdown=False):
        for filename in filenames:
            os.remove(os.path.join(root, filename))
        for directory in directories:
            os.rmdir(os.path.join(root, directory))
    os.rmdir(path)


def test_approved_batch_reads_its_own_image_while_paused_default_upload_stays_restricted():
    _run_isolation_scenario(restricted_runs_first=False)


def test_restriction_holds_when_default_upload_runs_before_the_approved_batch():
    _run_isolation_scenario(restricted_runs_first=True)
