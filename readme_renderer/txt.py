# Copyright 2015 Donald Stufft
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

from html import escape as html_escape
from typing import Any

from .clean import clean
from .result import (
    Format,
    StageName,
    StageStatus,
    StageReport,
    RenderResult,
    build_result,
)


def render_result(raw: str, **kwargs: Any) -> RenderResult:
    """Render plain text through the parse/render/clean stages.

    Plain text has no markup parser: the source is the document itself,
    newlines become ``<br>`` and the result is cleaned with only ``<br>``
    allowed.  Unlike the markup formats, cleaning always runs, even for an
    empty or whitespace-only draft.
    """
    parse = StageReport(
        StageName.PARSE,
        StageStatus.EMPTY if raw == "" else StageStatus.OK,
        output=raw,
    )

    rendered = html_escape(raw).replace("\n", "<br>")
    render_stage = StageReport(
        StageName.RENDER,
        StageStatus.OK,
        output=rendered,
    )

    cleaned = clean(rendered, tags={"br"})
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
        format=Format.TEXT.value,
        source=raw,
        parse=parse,
        render=render_stage,
        clean=clean_stage,
    )


def render(raw: str, **kwargs: Any) -> str | None:
    return render_result(raw, **kwargs).clean.output
