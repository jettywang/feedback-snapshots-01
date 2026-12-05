# coding=utf-8
"""Export the link-visibility DOCX to the four review samples.

Produces, next to this script:

* internal.html  - HTML with link_policy="all" (intranet knowledge base)
* external.html  - HTML with link_policy="document_anchors" (partners)
* internal.md    - Markdown with link_policy="all"
* external.md    - Markdown with link_policy="document_anchors"
* export-manifest.json - hashes and conversion messages for the run

Run from the repository root:

    .venv/bin/python samples/export_samples.py
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys

SAMPLES_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SAMPLES_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if SAMPLES_DIR not in sys.path:
    sys.path.insert(0, SAMPLES_DIR)

import mammoth  # noqa: E402
import build_report_docx as builder  # noqa: E402


PROFILES = [
    {
        "audience": "internal",
        "policy": "all",
        "format": "html",
        "filename": "internal.html",
        "description": "内网知识库：保留关系链接、字段链接、图片点击与文件内书签的全部目的地。",
    },
    {
        "audience": "external",
        "policy": "document_anchors",
        "format": "html",
        "filename": "external.html",
        "description": "合作方外发：仅保留文件内 _Toc 目录锚点；站外目的地收起，文字/替代文本/图片保留。",
    },
    {
        "audience": "internal",
        "policy": "all",
        "format": "markdown",
        "filename": "internal.md",
        "description": "内网知识库 Markdown：保留全部链接目的地。",
    },
    {
        "audience": "external",
        "policy": "document_anchors",
        "format": "markdown",
        "filename": "external.md",
        "description": "合作方外发 Markdown：仅保留文件内锚点链接与获准公开的图片/文字。",
    },
]


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main():
    docx_path = builder.write_report_docx()
    with open(docx_path, "rb") as fileobj:
        docx_bytes = fileobj.read()

    manifest = {
        "source_docx": os.path.relpath(docx_path, REPO_ROOT),
        "source_docx_sha256": hashlib.sha256(docx_bytes).hexdigest(),
        "samples": [],
    }

    for profile in PROFILES:
        convert = (
            mammoth.convert_to_html
            if profile["format"] == "html"
            else mammoth.convert_to_markdown
        )
        with io.BytesIO(docx_bytes) as docx_file:
            result = convert(docx_file, link_policy=profile["policy"])

        output_path = os.path.join(SAMPLES_DIR, profile["filename"])
        with io.open(output_path, "w", encoding="utf-8") as output_file:
            output_file.write(result.value)

        messages = [
            {"type": message.type, "message": message.message}
            for message in result.messages
        ]
        entry = {
            "audience": profile["audience"],
            "format": profile["format"],
            "link_policy": profile["policy"],
            "filename": profile["filename"],
            "description": profile["description"],
            "sha256": _sha256(result.value),
            "bytes": len(result.value.encode("utf-8")),
            "messages": messages,
        }
        manifest["samples"].append(entry)
        print(
            "{audience:>8} {format:<8} policy={policy:<18} -> {filename} "
            "({bytes} bytes, {messages} messages)".format(
                audience=profile["audience"],
                format=profile["format"],
                policy=profile["policy"],
                filename=profile["filename"],
                bytes=entry["bytes"],
                messages=len(messages),
            )
        )
        for message in messages:
            print("  [{0}] {1}".format(message["type"], message["message"]))

    manifest_path = os.path.join(SAMPLES_DIR, "export-manifest.json")
    with io.open(manifest_path, "w", encoding="utf-8") as manifest_file:
        json.dump(manifest, manifest_file, ensure_ascii=False, indent=2)
        manifest_file.write("\n")
    print("wrote {0}".format(os.path.relpath(manifest_path, REPO_ROOT)))


if __name__ == "__main__":
    main()
