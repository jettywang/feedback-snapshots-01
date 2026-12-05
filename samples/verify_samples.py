# coding=utf-8
"""Re-read the exported samples and verify the link-visibility contract.

Checks the four files produced by export_samples.py against the source
DOCX:

1. The source DOCX is a valid package containing the relationship link,
   the HYPERLINK field, the alt-text image click and the _Toc bookmarks.
2. Internal HTML/Markdown keep every off-document destination live.
3. External HTML/Markdown collapse every off-document destination while
   keeping the TOC/bookmark jumps working.
4. The public figure's image bytes in every output are the original
   word/media/figure.png bytes and the alt text is intact.
5. The publicly licensed caption, link text and navigation text survive
   the collapse and still belong to the original item.
6. Re-converting the source reproduces the committed samples (source
   reusability / determinism).

Exit code is 0 only when every check passes.

Run:  .venv/bin/python samples/verify_samples.py
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import sys
import zipfile
from html.parser import HTMLParser

SAMPLES_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SAMPLES_DIR)
for path in (REPO_ROOT, SAMPLES_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import mammoth  # noqa: E402
import build_report_docx as builder  # noqa: E402


BOOKMARK_NAMES = [name for name, _label, _page in builder.TOC_ENTRIES]
EXPECTED_HREF_TARGETS = ["#" + name for name in BOOKMARK_NAMES]


class CheckReport(object):
    def __init__(self):
        self.checks = []

    def check(self, check_id, name, condition, detail=""):
        self.checks.append({
            "id": check_id,
            "name": name,
            "passed": bool(condition),
            "detail": detail,
        })
        marker = "PASS" if condition else "FAIL"
        print("[{0}] {1} {2}".format(marker, check_id, name))
        if detail and not condition:
            print("       {0}".format(detail))
        return condition

    @property
    def all_passed(self):
        return all(check["passed"] for check in self.checks)


class _HtmlReader(HTMLParser):
    def __init__(self):
        super(_HtmlReader, self).__init__(convert_charrefs=True)
        self.anchors = []
        self.images = []
        self._anchor_stack = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "a":
            self._anchor_stack.append({
                "href": attributes.get("href"),
                "id": attributes.get("id"),
                "text": [],
            })
        elif tag == "img":
            self.images.append({
                "alt": attributes.get("alt"),
                "src": attributes.get("src"),
            })

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self._anchor_stack:
            self._anchor_stack[-1]["text"].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._anchor_stack:
            anchor = self._anchor_stack.pop()
            anchor["text"] = "".join(anchor["text"])
            self.anchors.append(anchor)


def unescape_markdown(value):
    return re.sub(r"\\([\\`*_{}\[\]()#+\-.!])", r"\1", value)


def decode_data_uri(src):
    match = re.match(r"data:image/([\w.+-]+);base64,(.*)$", src, re.S)
    if match is None:
        return None
    return base64.b64decode(match.group(2))


def read_sample(filename):
    path = os.path.join(SAMPLES_DIR, filename)
    with io.open(path, "r", encoding="utf-8") as fileobj:
        return fileobj.read()


def parse_html(html):
    reader = _HtmlReader()
    reader.feed(html)
    reader.close()
    return reader


def extract_markdown_images(markdown_text):
    images = []
    for alt, src in re.findall(r"!\[([^\]]*)\]\((data:image/[\w.+-]+;base64,[^)]*)\)", markdown_text, re.S):
        images.append({"alt": alt, "src": src})
    return images


def extract_markdown_anchor_targets(markdown_text):
    return re.findall(r"\]\((#[^)]*)\)", markdown_text)


def extract_markdown_bookmark_ids(markdown_text):
    return re.findall(r'<a\s+id="([^"]+)"\s*></a>', markdown_text)


def verify_source_package(report, docx_bytes, original_png):
    check = report.check

    try:
        archive = zipfile.ZipFile(io.BytesIO(docx_bytes))
        names = set(archive.namelist())
        zip_ok = True
        zip_detail = ""
    except Exception as error:  # pragma: no cover - defensive
        archive = None
        names = set()
        zip_ok = False
        zip_detail = repr(error)
    check(
        "S1", "源 DOCX 是可打开的 ZIP/OOXML 包",
        zip_ok and "[Content_Types].xml" in names and "word/document.xml" in names,
        zip_detail or "parts={0}".format(sorted(names)),
    )

    required_parts = [
        "[Content_Types].xml",
        "_rels/.rels",
        "word/document.xml",
        "word/_rels/document.xml.rels",
        "word/styles.xml",
        "word/media/figure.png",
        "docProps/core.xml",
        "docProps/custom.xml",
    ]
    missing = [part for part in required_parts if part not in names]
    check("S2", "源 DOCX 包含关系、样式、媒体与许可元数据部件", not missing,
          "missing={0}".format(missing))

    document_xml = archive.read("word/document.xml").decode("utf-8") if archive else ""
    rels_xml = archive.read("word/_rels/document.xml.rels").decode("utf-8") if archive else ""
    custom_xml = archive.read("docProps/custom.xml").decode("utf-8") if archive else ""

    markers = {
        "显式关系链接 rIdRelNav": 'r:id="rIdRelNav"' in document_xml,
        "公开图片点击 rIdImgClick": 'r:id="rIdImgClick"' in document_xml,
        "公开链接文字 rIdPubText": 'r:id="rIdPubText"' in document_xml,
        "图片嵌入 r:embed=rIdImg1": 'r:embed="rIdImg1"' in document_xml,
        "HYPERLINK 字段指令": 'HYPERLINK "{0}"'.format(builder.PORTAL_DESTINATION) in document_xml,
        "图片替代文字 descr": builder.ALT_TEXT in document_xml,
        "TOC 域": "TOC \\o" in document_xml,
        "书签 _Toc_Chapter1..Appendix": all(name in document_xml for name in BOOKMARK_NAMES),
        "分页符（两页文档）": 'w:type="page"' in document_xml,
    }
    failed_markers = [name for name, ok in markers.items() if not ok]
    check("S3", "源 document.xml 同时含关系链接、字段链接、可点图片、TOC 书签与分页",
          not failed_markers, "missing markers={0}".format(failed_markers))

    rels_checks = {
        "门户关系目标与字段同一目的地": builder.PORTAL_DESTINATION in rels_xml,
        "公开目的地在图片点击关系": 'Id="rIdImgClick"' in rels_xml and builder.PUBLIC_DESTINATION in rels_xml,
        "公开目的地在链接文字关系": 'Id="rIdPubText"' in rels_xml and builder.PUBLIC_DESTINATION in rels_xml,
        "超链接关系标记 External": rels_xml.count('TargetMode="External"') >= 3,
        "CC0 许可元数据": "CC0-1.0" in custom_xml and builder.PUBLIC_DESTINATION in custom_xml,
    }
    failed_rels = [name for name, ok in rels_checks.items() if not ok]
    check("S4", "关系部件按实际来源记录 External 目标与公开许可元数据",
          not failed_rels, "failed={0}".format(failed_rels))

    media_bytes = archive.read("word/media/figure.png") if archive else b""
    check(
        "S5", "包内原始图片字节与构建器生成的 PNG 一致（原项资产）",
        media_bytes == original_png and media_bytes.startswith(b"\x89PNG\r\n\x1a\n"),
        "media sha256={0}".format(hashlib.sha256(media_bytes).hexdigest()),
    )
    return media_bytes


def verify_html_sample(report, filename, profile, media_bytes):
    html = read_sample(filename)
    reader = parse_html(html)
    hrefs = [anchor["href"] for anchor in reader.anchors if anchor["href"] is not None]
    anchor_ids = {anchor["id"] for anchor in reader.anchors if anchor["id"]}
    images = reader.images

    prefix = "H-{0}".format(profile)

    check = report.check
    check(prefix + "1", "{0}: 文件非空且为 HTML".format(filename),
          len(html) > 100 and html.lstrip().startswith("<p>") or "<h1>" in html)

    # Bookmark navigation resolves in both profiles.
    for target in EXPECTED_HREF_TARGETS:
        name = target[1:]
        check(prefix + "-toc-" + name,
              "{0}: 目录链接 {1} 存在且有同名书签 id".format(filename, target),
              target in hrefs and name in anchor_ids,
              "hrefs={0} ids={1}".format(hrefs, sorted(anchor_ids)))

    image_summary = [
        {"alt": image["alt"], "src_prefix": (image["src"] or "")[:30],
         "src_length": len(image["src"] or "")}
        for image in images
    ]
    check(prefix + "-img-count", "{0}: 恰好一张图片".format(filename), len(images) == 1,
          "images={0}".format(image_summary))
    if images:
        image = images[0]
        check(prefix + "-img-alt", "{0}: 图片替代文字与原项一致".format(filename),
              image["alt"] == builder.ALT_TEXT,
              "alt={0!r}".format(image["alt"]))
        decoded = decode_data_uri(image["src"] or "")
        check(prefix + "-img-bytes", "{0}: data URI 图片字节来自原 DOCX 媒体项".format(filename),
              decoded == media_bytes,
              "decoded sha={0}".format(hashlib.sha256(decoded or b"").hexdigest()))

    for text_id, text in [
        ("nav", builder.NAV_LABEL),
        ("public-link", builder.PUBLIC_LINK_TEXT),
        ("caption", builder.CAPTION_TEXT),
        ("alt", builder.ALT_TEXT),
    ]:
        found = text in html
        check(prefix + "-text-" + text_id,
              "{0}: 获准公开文字仍在结果中（{1}）".format(filename, text_id),
              found, "" if found else "missing text={0}".format(text[:40]))

    if profile == "internal":
        check(prefix + "-portal-rel", "{0}: 内部版保留门户关系/字段目的地（2 处）".format(filename),
              hrefs.count(builder.PORTAL_DESTINATION) == 2,
              "count={0}".format(hrefs.count(builder.PORTAL_DESTINATION)))
        check(prefix + "-public-rel", "{0}: 内部版保留公开条目目的地（图片点击+链接文字，2 处）".format(filename),
              hrefs.count(builder.PUBLIC_DESTINATION) == 2,
              "count={0}".format(hrefs.count(builder.PUBLIC_DESTINATION)))
        wrapped_image = any(
            anchor["href"] == builder.PUBLIC_DESTINATION
            and any(img["alt"] == builder.ALT_TEXT for img in images)
            for anchor in reader.anchors
        )
        check(prefix + "-image-wrapped", "{0}: 内部版图片仍是指向公开目的地的活链接".format(filename),
              wrapped_image)
    else:
        external_hrefs = [href for href in hrefs if href and not href.startswith("#")]
        check(prefix + "-no-offsite-href",
              "{0}: 外发版所有 href 均为文件内锚点，无站外目的地".format(filename),
              not external_hrefs, "off-site hrefs={0}".format(external_hrefs))
        check(prefix + "-no-url-text",
              "{0}: 外发版原始 URL 字符串均已收起".format(filename),
              builder.PORTAL_DESTINATION not in html and builder.PUBLIC_DESTINATION not in html)

        unresolved = [href for href in hrefs
                       if href.startswith("#") and href[1:] not in anchor_ids]
        check(prefix + "-anchors-resolve",
              "{0}: 每个锚点 href 都能在同文件找到书签 id".format(filename),
              not unresolved, "unresolved={0}".format(unresolved))

        nav_in_live_anchor = [
            anchor for anchor in reader.anchors
            if anchor["href"] and builder.NAV_LABEL in anchor["text"]
        ]
        public_text_in_live_anchor = [
            anchor for anchor in reader.anchors
            if anchor["href"] and builder.PUBLIC_LINK_TEXT in anchor["text"]
        ]
        check(prefix + "-nav-collapsed",
              "{0}: 两处导航文字不再带活链接".format(filename),
              not nav_in_live_anchor)
        check(prefix + "-public-text-collapsed",
              "{0}: 公开链接文字保留但目的地已收起".format(filename),
              not public_text_in_live_anchor)


def verify_markdown_sample(report, filename, profile, media_bytes):
    raw = read_sample(filename)
    markdown = unescape_markdown(raw)

    prefix = "M-{0}".format(profile)
    check = report.check

    check(prefix + "1", "{0}: 文件非空 Markdown".format(filename), len(raw) > 100)

    bookmark_ids = extract_markdown_bookmark_ids(raw)
    for name in BOOKMARK_NAMES:
        check(prefix + "-bookmark-" + name,
              "{0}: 书签锚点 <a id=\"{1}\"></a> 存在".format(filename, name),
              name in bookmark_ids, "ids={0}".format(bookmark_ids))

    targets = extract_markdown_anchor_targets(markdown)
    for target in EXPECTED_HREF_TARGETS:
        check(prefix + "-toc-" + target[1:],
              "{0}: Markdown 目录链接 {1} 指向已有书签".format(filename, target),
              target in targets and target[1:] in bookmark_ids,
              "targets={0}".format(targets))

    images = extract_markdown_images(markdown)
    md_image_summary = [
        {"alt": image["alt"], "src_length": len(image["src"])}
        for image in images
    ]
    check(prefix + "-img-count", "{0}: 恰好一张 Markdown 图片".format(filename),
          len(images) == 1, "images={0}".format(md_image_summary))
    if images:
        image = images[0]
        check(prefix + "-img-alt", "{0}: Markdown 图片替代文字与原项一致".format(filename),
              image["alt"] == builder.ALT_TEXT, "alt={0!r}".format(image["alt"]))
        decoded = decode_data_uri(image["src"])
        check(prefix + "-img-bytes", "{0}: Markdown data URI 图片字节来自原 DOCX 媒体项".format(filename),
              decoded == media_bytes,
              "decoded sha={0}".format(hashlib.sha256(decoded or b"").hexdigest()))

    for text_id, text in [
        ("nav", builder.NAV_LABEL),
        ("public-link", builder.PUBLIC_LINK_TEXT),
        ("caption", builder.CAPTION_TEXT),
        ("alt", builder.ALT_TEXT),
    ]:
        found = text in markdown
        check(prefix + "-text-" + text_id,
              "{0}: 获准公开文字仍在 Markdown 中（{1}）".format(filename, text_id),
              found, "" if found else "missing={0}".format(text[:40]))

    if profile == "internal":
        check(prefix + "-portal-links", "{0}: 内部版保留门户目的地链接（2 处）".format(filename),
              markdown.count("]({0})".format(builder.PORTAL_DESTINATION)) == 2,
              "count={0}".format(markdown.count(builder.PORTAL_DESTINATION)))
        check(prefix + "-public-links", "{0}: 内部版保留公开目的地链接（图片外层+文字，2 处）".format(filename),
              markdown.count("]({0})".format(builder.PUBLIC_DESTINATION)) == 2,
              "count={0}".format(markdown.count(builder.PUBLIC_DESTINATION)))
    else:
        check(prefix + "-no-http-targets",
              "{0}: 外发版 Markdown 已无任何 http(s) 目的地".format(filename),
              "http://" not in markdown and "https://" not in markdown)
        check(prefix + "-no-url-text",
              "{0}: 外发版原始 URL 字符串均已收起".format(filename),
              builder.PORTAL_DESTINATION not in markdown and builder.PUBLIC_DESTINATION not in markdown)
        unresolved = [target for target in targets
                      if target.startswith("#") and target[1:] not in bookmark_ids]
        check(prefix + "-anchors-resolve",
              "{0}: 每个 Markdown 锚点目标都有对应书签".format(filename),
              not unresolved, "unresolved={0}".format(unresolved))
        check(prefix + "-image-standalone",
              "{0}: 外发版图片不再被站外链接包裹（独立图片语法）".format(filename),
              bool(re.search(r"!\[[^\]]*\]\(data:image/[^)]*\)\s*$", markdown, re.M))
              or ("![{0}](data:image".format(builder.ALT_TEXT) in markdown))


def verify_reproducibility(report, docx_bytes):
    check = report.check
    conversions = [
        ("internal.html", mammoth.convert_to_html, "all"),
        ("external.html", mammoth.convert_to_html, "document_anchors"),
        ("internal.md", mammoth.convert_to_markdown, "all"),
        ("external.md", mammoth.convert_to_markdown, "document_anchors"),
    ]
    for filename, convert, policy in conversions:
        with io.BytesIO(docx_bytes) as fileobj:
            reproduced = convert(fileobj, link_policy=policy).value
        committed = read_sample(filename)
        check("R-" + filename,
              "重新转换源 DOCX 可复现已提交的 {0}（源文件可重复使用）".format(filename),
              reproduced == committed,
              "reproduced {0} chars vs committed {1}".format(len(reproduced), len(committed)))


def write_reports(report):
    report_json = os.path.join(SAMPLES_DIR, "verification-report.json")
    with io.open(report_json, "w", encoding="utf-8") as fileobj:
        json.dump({"all_passed": report.all_passed, "checks": report.checks},
                  fileobj, ensure_ascii=False, indent=2)
        fileobj.write("\n")

    passed = sum(1 for check in report.checks if check["passed"])
    total = len(report.checks)
    lines = [
        "# 样例复核报告（verify_samples.py 生成）",
        "",
        "- 结论：**{0}**（{1}/{2} 项检查通过）".format(
            "全部通过" if report.all_passed else "存在失败", passed, total),
        "- 复核对象：`samples/link-visibility-report.docx` 与四份导出样例",
        "- 复核方式：重新读取 HTML/Markdown，解析锚点、图片与替代文字，并回比源 DOCX 媒体字节",
        "",
        "| 检查 | 内容 | 结果 | 明细 |",
        "| --- | --- | --- | --- |",
    ]
    for check in report.checks:
        detail = check["detail"] if not check["passed"] else ""
        detail = (detail or "").replace("|", "\\|").replace("\n", " ")
        name = check["name"].replace("|", "\\|")
        lines.append("| `{0}` | {1} | {2} | {3} |".format(
            check["id"], name, "✅" if check["passed"] else "❌", detail))
    lines.append("")
    report_md = os.path.join(SAMPLES_DIR, "VERIFICATION.md")
    with io.open(report_md, "w", encoding="utf-8") as fileobj:
        fileobj.write("\n".join(lines))
    return report_json, report_md


def main():
    docx_path = builder.write_report_docx()
    with open(docx_path, "rb") as fileobj:
        docx_bytes = fileobj.read()
    original_png = builder.build_figure_png()

    report = CheckReport()
    media_bytes = verify_source_package(report, docx_bytes, original_png)

    verify_html_sample(report, "internal.html", "internal", media_bytes)
    verify_html_sample(report, "external.html", "external", media_bytes)
    verify_markdown_sample(report, "internal.md", "internal", media_bytes)
    verify_markdown_sample(report, "external.md", "external", media_bytes)
    verify_reproducibility(report, docx_bytes)

    report_json, report_md = write_reports(report)
    print("")
    print("wrote {0}".format(os.path.relpath(report_json, REPO_ROOT)))
    print("wrote {0}".format(os.path.relpath(report_md, REPO_ROOT)))
    print("RESULT: {0} ({1}/{2} checks passed)".format(
        "ALL PASS" if report.all_passed else "FAILURES",
        sum(1 for check in report.checks if check["passed"]),
        len(report.checks),
    ))
    return 0 if report.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
