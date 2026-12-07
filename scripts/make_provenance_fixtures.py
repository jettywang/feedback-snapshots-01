#!/usr/bin/env python
# Copyright (c) 2005-2012 Stephen John Machin, Lingfo Pty Ltd
# This script is part of the xlrd package, which is released under a
# BSD-style licence.
"""
Regenerate the two same-named provenance fixtures.

The test suite only needs the resulting ``.xls`` files; this script exists so
they can be rebuilt deterministically.  It writes two minimal OOXML workbooks
with the standard library and then asks LibreOffice (``soffice``) to save them
as BIFF 8 ``.xls`` via the "MS Excel 97" filter.

Both outputs are called ``ledger.xls`` but live in different directories.  The
shared worksheet ``Ledger`` is deliberately at a different directory index in
each (0 in the path archive, 1 in the bytes archive) and carries different
cell values so the two origins can never be confused.

Usage::

    python scripts/make_provenance_fixtures.py [output_dir] [soffice_binary]
"""

from __future__ import print_function

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

SHEET_NAME = "Ledger"

PATH_SHEETS = [
    (SHEET_NAME, [["A-Ledger-A1"], ["A-Ledger-A2"]]),
    ("Alpha", [["A-Alpha-A1"]]),
    ("Notes", [["A-Notes-A1"]]),
]
BYTES_SHEETS = [
    ("Bravo", [["B-Bravo-A1"]]),
    (SHEET_NAME, [["B-Ledger-A1"], ["B-Ledger-A2"], ["B-Ledger-A3"]]),
    ("Omega", [["B-Omega-A1"]]),
]

CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"""

ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""


def col_letter(index):
    letters = ""
    index += 1
    while index:
        index, remainder = divmod(index - 1, 26)
        letters = chr(65 + remainder) + letters
    return letters


def worksheet_xml(rows):
    parts = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData>',
    ]
    for row_index, row in enumerate(rows, 1):
        parts.append('<row r="%d">' % row_index)
        for col_index, value in enumerate(row):
            ref = "%s%d" % (col_letter(col_index), row_index)
            parts.append(
                '<c r="%s" t="inlineStr"><is><t>%s</t></is></c>' % (ref, value)
            )
        parts.append("</row>")
    parts.append("</sheetData></worksheet>")
    return "".join(parts)


def workbook_xml(names):
    sheets = "".join(
        '<sheet name="%s" sheetId="%d" r:id="rId%d"/>'
        % (name, index + 1, index + 1)
        for index, name in enumerate(names)
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>%s</sheets></workbook>"
    ) % sheets


def workbook_rels(count):
    relationships = "".join(
        '<Relationship Id="rId%d" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet%d.xml"/>' % (index + 1, index + 1)
        for index in range(count)
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        "%s</Relationships>"
    ) % relationships


def write_xlsx(path, sheets):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", CONTENT_TYPES)
        archive.writestr("_rels/.rels", ROOT_RELS)
        archive.writestr("xl/workbook.xml", workbook_xml([s[0] for s in sheets]))
        archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels(len(sheets)))
        for index, (_, rows) in enumerate(sheets, 1):
            archive.writestr(
                "xl/worksheets/sheet%d.xml" % index, worksheet_xml(rows)
            )


def convert_to_xls(soffice, workdir, profile_dir):
    args = [
        soffice,
        "-env:UserInstallation=file://%s" % profile_dir,
        "--headless",
        "--convert-to",
        "xls:MS Excel 97",
        "path_ledger.xlsx",
        "bytes_ledger.xlsx",
        "--outdir",
        workdir,
    ]
    subprocess.check_call(args, cwd=workdir)


def main(output_dir=None, soffice=None):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if output_dir is None:
        output_dir = os.path.join(
            repo_root, "tests", "samples", "provenance"
        )
    if soffice is None:
        soffice = os.environ.get("SOFFICE", "soffice")

    workdir = tempfile.mkdtemp(prefix="provenance-fixtures-")
    try:
        write_xlsx(os.path.join(workdir, "path_ledger.xlsx"), PATH_SHEETS)
        write_xlsx(os.path.join(workdir, "bytes_ledger.xlsx"), BYTES_SHEETS)
        profile_dir = os.path.join(workdir, "lo-profile")
        convert_to_xls(soffice, workdir, profile_dir)

        targets = [
            ("path_ledger.xls", os.path.join("path_archive", "ledger.xls")),
            ("bytes_ledger.xls", os.path.join("bytes_archive", "ledger.xls")),
        ]
        for source_name, relative_target in targets:
            target = os.path.join(output_dir, relative_target)
            if not os.path.exists(os.path.dirname(target)):
                os.makedirs(os.path.dirname(target))
            shutil.copyfile(
                os.path.join(workdir, source_name), target
            )
            print("wrote", target)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
