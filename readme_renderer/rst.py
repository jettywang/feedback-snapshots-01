# Copyright 2014 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import io
from typing import IO, Any, ClassVar

from docutils.core import publish_parts
from docutils.nodes import Element
from docutils.utils import SystemMessage
from docutils.writers.html5_polyglot import HTMLTranslator, Writer

from .clean import clean
from .result import (
    Format,
    StageName,
    StageStatus,
    StageReport,
    RenderResult,
    build_result,
)


class ReadMeHTMLTranslator(HTMLTranslator):

    # Overrides base class not to output `<object>` tag for SVG images.
    object_image_types: ClassVar[dict[str, str]] = {}

    def emptytag(
        self,
        node: Element,
        tagname: str,
        suffix: str = "\n",
        **attributes: Any
    ) -> Any:
        """Override this to add back the width/height attributes."""
        if tagname == "img":
            if "width" in node:
                attributes["width"] = node["width"]
            if "height" in node:
                attributes["height"] = node["height"]

        return super().emptytag(
            node, tagname, suffix, **attributes
        )

    def read_size_with_PIL(self, node: Element) -> None:  # noqa: N802
        """
        We disable ``file_insertion_enabled`` for security,
        which means docutils can't read images to compute ``:scale:`` dimensions
        and emits a WARNING/2 that our ``halt_level=2`` would turn fatal.
        Skip the probe so the image renders at natural size
        instead of aborting render.
        """
        return


class _WarningStream:
    """Proxy a docutils warning stream while counting written characters.

    The empty-RST fallback has to know whether docutils already reported
    anything.  Checking ``stream.tell()`` fails on pipe-backed streams such
    as a captured CLI stderr (``io.UnsupportedOperation``), so writes are
    counted instead while every other attribute is delegated to the real
    stream.
    """

    def __init__(self, stream: IO[str]) -> None:
        self._stream = stream
        self.written = 0

    def write(self, text: str) -> int:
        self.written += len(text)
        return self._stream.write(text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


SETTINGS = {
    # Cloaking email addresses provides a small amount of additional
    # privacy protection for email addresses inside of a chunk of ReST.
    "cloak_email_addresses": True,

    # Prevent a lone top level heading from being promoted to document
    # title (and thus dropped from the rendered output), and second
    # level headings from being promoted to top level. Keeps heading
    # levels literal, consistent with how Markdown renders headings.
    "doctitle_xform": False,

    # Prevent a lone subsection heading from being demoted to a
    # non-heading subtitle paragraph. See doctitle_xform above.
    "sectsubtitle_xform": False,

    # Render the top-level heading as <h1>, consistent with Markdown.
    "initial_header_level": 1,

    # Prevent local files from being included into the rendered output.
    # This is a security concern because people can insert files
    # that are part of the system, such as /etc/passwd.
    "file_insertion_enabled": False,

    # Halt rendering and throw an exception if there was any errors or
    # warnings from docutils.
    "halt_level": 2,

    # Output math blocks as LaTeX that can be interpreted by MathJax for
    # a prettier display of Math formulas.
    # Pass a dummy path to suppress docutils warning and emit HTML.
    "math_output": "MathJax /dummy.js",

    # Disable raw html as enabling it is a security risk, we do not want
    # people to be able to include any old HTML in the final output.
    "raw_enabled": False,

    # Disable all system messages from being reported.
    "report_level": 5,

    # Use typographic quotes, and transform --, ---, and ... into their
    # typographic counterparts.
    "smart_quotes": True,

    # Strip all comments from the rendered output.
    "strip_comments": True,

    # Use the short form of syntax highlighting so that the generated
    # Pygments CSS can be used to style the output.
    "syntax_highlight": "short",

    # Maximum width (in characters) for one-column field names.
    # 0 means "no limit"
    "field_name_limit": 0,

    # Add self-referential links to section headings, allowing users to
    # easily link to specific sections.
    "section_self_link": True,

    # Prefix generated IDs and anchors with a string
    "id_prefix": "user-content-"
}


_NO_CONTENT_MESSAGE = "No content rendered from RST source."


def render_result(
    raw: str,
    stream: IO[str] | None = None,
    **kwargs: Any
) -> RenderResult:
    """Render reStructuredText and report every pipeline stage.

    Docutils parses and renders in a single ``publish_parts`` call; its
    combined output is recorded as the render-stage candidate.  Cleaning is
    only reached when that candidate is non-empty, matching :func:`render`.
    """
    if stream is None:
        # Use a io.StringIO as the warning stream to prevent warnings from
        # being printed to sys.stderr.
        stream = io.StringIO()

    warning_stream = _WarningStream(stream)
    settings = SETTINGS.copy()
    settings["warning_stream"] = warning_stream

    writer = Writer()
    writer.translator_class = ReadMeHTMLTranslator

    parse = StageReport(
        StageName.PARSE,
        StageStatus.EMPTY if raw == "" else StageStatus.OK,
        output=raw,
    )

    try:
        parts = publish_parts(raw, writer=writer, settings_overrides=settings)
    except SystemMessage as exc:
        message = str(exc) or "Docutils reported a system message."
        diagnostics = (message,) if message else ()
        return build_result(
            format=Format.RST.value,
            source=raw,
            parse=parse,
            render=StageReport(
                StageName.RENDER,
                StageStatus.FAILED,
                message=message,
            ),
            clean=StageReport(
                StageName.CLEAN,
                StageStatus.NOT_RUN,
                message="Rendering raised before a candidate was produced.",
            ),
            diagnostics=diagnostics,
        )
    else:
        rendered = parts.get("docinfo", "") + parts.get("fragment", "")

    if not rendered:
        # If docutils wrote nothing to the warning stream, add our own note.
        # The write counter works for seekable StringIO and pipe-backed stderr
        # alike; ``tell()`` would raise on a non-seekable pipe.
        if warning_stream.written == 0:
            stream.write(_NO_CONTENT_MESSAGE + "\n")
        getvalue = getattr(stream, "getvalue", None)
        stream_text = getvalue() if callable(getvalue) else ""
        diagnostics = (stream_text,) if stream_text else ()
        return build_result(
            format=Format.RST.value,
            source=raw,
            parse=parse,
            render=StageReport(
                StageName.RENDER,
                StageStatus.EMPTY,
                output=rendered,
                message=_NO_CONTENT_MESSAGE,
            ),
            clean=StageReport(
                StageName.CLEAN,
                StageStatus.SKIPPED,
                message="No HTML candidate reached the cleaner.",
            ),
            diagnostics=diagnostics,
        )

    render_stage = StageReport(
        StageName.RENDER,
        StageStatus.OK,
        output=rendered,
    )

    cleaned = clean(rendered)
    if cleaned is None:
        clean_stage = StageReport(
            StageName.CLEAN,
            StageStatus.FAILED,
            output=None,
            message="The cleaner raised ValueError and rejected the HTML.",
        )
    else:
        clean_stage = StageReport(
            StageName.CLEAN,
            StageStatus.OK,
            output=cleaned,
        )

    return build_result(
        format=Format.RST.value,
        source=raw,
        parse=parse,
        render=render_stage,
        clean=clean_stage,
    )


def render(
    raw: str,
    stream: IO[str] | None = None,
    **kwargs: Any
) -> str | None:
    return render_result(raw, stream=stream, **kwargs).clean.output
