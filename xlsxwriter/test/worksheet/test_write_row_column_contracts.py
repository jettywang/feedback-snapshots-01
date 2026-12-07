###############################################################################
#
# Tests for XlsxWriter.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import io
import unittest
from datetime import date
from xml.etree import ElementTree
from zipfile import ZipFile

from xlsxwriter.workbook import Workbook


class TicketId:
    """A custom value object that can be converted to a number."""

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return self.value

    def __float__(self):
        return float(self.value)


def _local_name(tag):
    return tag.rsplit("}", 1)[-1]


def _read_package(buffer):
    """Read cell values and shared strings back from a generated package."""
    with ZipFile(io.BytesIO(buffer.getvalue())) as archive:
        sheet = ElementTree.fromstring(archive.read("xl/worksheets/sheet1.xml"))
        if "xl/sharedStrings.xml" in archive.namelist():
            shared_strings_xml = ElementTree.fromstring(
                archive.read("xl/sharedStrings.xml")
            )
            shared_strings = ["".join(si.itertext()) for si in shared_strings_xml]
        else:
            shared_strings = []

    cells = {}
    for cell in sheet.iter():
        if _local_name(cell.tag) != "c":
            continue

        ref = cell.get("r")
        cell_type = cell.get("t")
        style = cell.get("s")
        value = ""
        for child in cell:
            if _local_name(child.tag) == "v":
                value = child.text or ""

        if cell_type == "s":
            cells[ref] = ("string", shared_strings[int(value)], style)
        elif cell_type == "inlineStr":
            text = "".join(
                child.text or ""
                for element in cell
                for child in element
                if _local_name(child.tag) == "t"
            )
            cells[ref] = ("string", text, style)
        elif cell_type == "b":
            cells[ref] = ("boolean", int(value), style)
        elif value:
            cells[ref] = ("number", float(value), style)
        else:
            cells[ref] = ("blank", None, style)

    return cells, shared_strings


class TestWriteRowColumnContracts(unittest.TestCase):
    """
    Test text and number column declarations for the bulk write methods.

    """

    def setUp(self):
        self.buffer = io.BytesIO()
        self.workbook = Workbook(
            self.buffer, {"strings_to_numbers": True, "in_memory": True}
        )
        self.worksheet = self.workbook.add_worksheet()
        self.text_format = self.workbook.add_format({"num_format": "@"})
        self.number_format = self.workbook.add_format({"num_format": "0"})

        # Column A is declared as text and column B as a normal number column.
        self.worksheet.set_column(0, 0, None, self.text_format)
        self.worksheet.set_column(1, 1, None, self.number_format)

    def _read(self):
        return _read_package(self.buffer)

    def test_row_and_column_keep_string_and_number_columns(self):
        """Test that write_row() and write_column() follow column declarations."""
        self.worksheet.write_row(0, 0, ["00123", "456"])
        self.worksheet.write_column(1, 0, ["00234", "00345"])

        # An explicit string is allowed to reference the original text even
        # when the report converts ordinary numeric strings.
        self.worksheet.write_string(3, 0, "00456")

        # A plain numeric string in the number column still becomes a number.
        self.worksheet.write(1, 1, "00789")

        self.workbook.close()
        cells, shared_strings = self._read()

        self.assertEqual(cells["A1"][:2], ("string", "00123"))
        self.assertEqual(cells["B1"][:2], ("number", 456.0))
        self.assertEqual(cells["A2"][:2], ("string", "00234"))
        self.assertEqual(cells["A3"][:2], ("string", "00345"))
        self.assertEqual(cells["A4"][:2], ("string", "00456"))
        self.assertEqual(cells["B2"][:2], ("number", 789.0))

        self.assertIn("00123", shared_strings)
        self.assertIn("00234", shared_strings)
        self.assertIn("00345", shared_strings)
        self.assertIn("00456", shared_strings)

    def test_custom_values_and_handler_fallthrough_follow_column(self):
        """Test custom values and handlers that return to the default path."""
        handled = []

        def keep_default(worksheet, row, col, token, cell_format=None):
            handled.append((row, col))
            return None

        self.worksheet.add_write_handler(TicketId, keep_default)

        # The same ticket value is passed via a custom value object and via a
        # handler that returns control to write(). Both must stay text in the
        # text column and become numbers in the number column.
        self.worksheet.write_row(0, 0, [TicketId("00123"), TicketId("00123")])
        self.worksheet.write_column(1, 0, [TicketId("00234")])
        self.worksheet.write_column(1, 1, [TicketId("00234")])

        # Plain strings in the same columns keep the same contracts.
        self.worksheet.write_column(2, 0, ["00345"])
        self.worksheet.write_column(2, 1, ["00345"])

        # An explicit string write keeps the original text instruction.
        self.worksheet.write_string(3, 0, "00123")

        self.workbook.close()
        cells, shared_strings = self._read()

        self.assertEqual(cells["A1"][:2], ("string", "00123"))
        self.assertEqual(cells["A2"][:2], ("string", "00234"))
        self.assertEqual(cells["A3"][:2], ("string", "00345"))
        self.assertEqual(cells["A4"][:2], ("string", "00123"))

        self.assertEqual(cells["B1"][:2], ("number", 123.0))
        self.assertEqual(cells["B2"][:2], ("number", 234.0))
        self.assertEqual(cells["B3"][:2], ("number", 345.0))

        # The handler only sees the custom value objects; ordinary strings
        # still go through the normal write() dispatch.
        self.assertEqual(handled, [(0, 0), (0, 1), (1, 0), (1, 1)])
        self.assertIn("00123", shared_strings)
        self.assertIn("00234", shared_strings)
        self.assertIn("00345", shared_strings)

    def test_handler_fallthrough_keeps_adjacent_approved_ids(self):
        """Test that a handler returning to the default path doesn't affect
        the neighbouring approved ticket IDs."""
        self.worksheet.write_row(0, 0, ["00123", "00234"])

        def keep_default(worksheet, row, col, token, cell_format=None):
            return None

        self.worksheet.add_write_handler(TicketId, keep_default)

        # A handler handles a custom value in the number column by returning
        # to the normal write() dispatch.
        self.worksheet.write(1, 1, TicketId("456"))
        self.worksheet.write_row(2, 0, ["00345", TicketId("789")])

        self.workbook.close()
        cells, shared_strings = self._read()

        self.assertEqual(cells["A1"][:2], ("string", "00123"))
        self.assertEqual(cells["B1"][:2], ("number", 234.0))
        self.assertEqual(cells["A3"][:2], ("string", "00345"))

        # The number column got the default numeric conversion.
        self.assertEqual(cells["B2"][:2], ("number", 456.0))
        self.assertEqual(cells["B3"][:2], ("number", 789.0))

        self.assertIn("00123", shared_strings)
        self.assertIn("00345", shared_strings)

    def test_explicit_number_and_datetime_entries_stay_numeric(self):
        """Test that write_number() and write_datetime() still work normally."""
        date_format = self.workbook.add_format({"num_format": "yyyy-mm-dd"})
        date_value = date(2026, 1, 1)

        self.worksheet.write_number(0, 0, 123)
        self.worksheet.write_number(1, 0, 12.5, self.text_format)
        self.worksheet.write_datetime(2, 0, date_value, date_format)
        self.worksheet.write(3, 0, date_value, date_format)
        self.worksheet.write(4, 0, 456)

        self.workbook.close()
        cells, shared_strings = self._read()

        self.assertEqual(cells["A1"][:2], ("number", 123.0))
        self.assertEqual(cells["A2"][:2], ("number", 12.5))
        self.assertEqual(cells["A3"][:2], ("number", 46023.0))
        self.assertEqual(cells["A4"][:2], ("number", 46023.0))
        self.assertEqual(cells["A5"][:2], ("number", 456.0))
        self.assertEqual(shared_strings, [])

    def test_each_cell_type_can_be_traced_to_the_write_call(self):
        """Test that the stored cell types identify the actual write method."""
        self.worksheet.write_row(0, 0, [TicketId("00123"), "456"])
        self.worksheet.write_datetime(1, 0, date(2026, 1, 1))

        self.worksheet.add_write_handler(TicketId, lambda *args: None)
        self.worksheet.write_string(2, 1, "00789")

        # The internal cell tuples record which write_*() call stored the cell.
        row = self.worksheet.table[0]
        self.assertEqual(row[0].__class__.__name__, "String")
        self.assertEqual(row[1].__class__.__name__, "Number")

        row = self.worksheet.table[1]
        self.assertEqual(row[0].__class__.__name__, "Datetime")

        row = self.worksheet.table[2]
        self.assertEqual(row[1].__class__.__name__, "String")

        self.workbook.close()
        cells, _ = self._read()

        self.assertEqual(cells["A1"][0], "string")
        self.assertEqual(cells["B1"][0], "number")
        self.assertEqual(cells["A2"][0], "number")
        self.assertEqual(cells["B3"][0], "string")


if __name__ == "__main__":
    unittest.main()
