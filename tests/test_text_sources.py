"""Source origins of the text and tail fragments of a parsed tree.

The fixture below has three fragments that display the same word, ``same``:

* the text after an empty ``<p id="lead">`` at the top of the ``div``;
* a note written between the ``<table>`` start tag and its cells, which the
  parser moves before the table and concatenates with the already stored
  ``lead`` fragment;
* the text of a cell and the text of the paragraph after the table.

Only the note is both moved and concatenated. The tests check where the
stored characters came from, not just what they display.
"""

from io import StringIO

from xml.etree import ElementTree

from tinyhtml5 import parse
from tinyhtml5.parser import HTMLParser
from tinyhtml5.treebuilder import get_text_sources


SOURCE = (
    '<div><p id="lead"></p>lead'
    '<table>s&#97;me<td id="cell">same</td></table>'
    '<p id="tail">same</p></div>'
)
NOTE_RAW = "s&#97;me"
NOTE_SPAN = (SOURCE.index(NOTE_RAW), SOURCE.index(NOTE_RAW) + len(NOTE_RAW))


def fragments_by_id(tree):
    lead = tree.find('.//{*}p[@id="lead"]')
    cell = tree.find('.//{*}td[@id="cell"]')
    tail = tree.find('.//{*}p[@id="tail"]')
    return lead, cell, tail


def test_moved_note_is_concatenated_and_keeps_its_own_range():
    parser = HTMLParser(namespace_html_elements=False)
    tree = parser.parse(SOURCE)
    lead, cell, tail = fragments_by_id(tree)

    # The note is moved before the table and stored in the tail of the
    # preceding paragraph, after the text already inserted there.
    assert lead.tail == "leadsame"
    assert cell.text == "same"
    assert tail.text == "same"
    assert tail.tail is None
    assert ElementTree.tostring(tree, encoding="unicode") == (
        '<html><head /><body><div><p id="lead" />leadsame<table><tbody><tr>'
        '<td id="cell">same</td></tr></tbody></table><p id="tail">same</p>'
        "</div></body></html>")

    source_map = get_text_sources(tree)
    assert source_map.text == SOURCE
    pieces = source_map.for_slot(lead, tail=True)
    assert [(piece.data, piece.offset) for piece in pieces] == [
        ("lead", 0), ("same", 4)]
    for piece in pieces:
        assert lead.tail[piece.offset:piece.offset + piece.length] == piece.data

    # Each piece keeps the range of the input that produced it. The moved
    # note is still tied to the entity spelling from inside the table, not
    # to the identical visible words in the cell or the trailing paragraph.
    lead_piece, note_piece = pieces
    assert lead_piece.span == (22, 26)
    assert lead_piece.raw == "lead"
    assert note_piece.span == NOTE_SPAN
    assert note_piece.raw == NOTE_RAW
    assert note_piece.position == (1, NOTE_SPAN[0])

    (cell_piece,) = source_map.for_slot(cell)
    assert (cell_piece.data, cell_piece.raw) == ("same", "same")
    assert cell_piece.span == (55, 59)
    (tail_piece,) = source_map.for_slot(tail)
    assert (tail_piece.data, tail_piece.raw) == ("same", "same")
    assert tail_piece.span == (85, 89)


def test_positions_are_lines_and_columns_of_the_normalized_source():
    source = "\r\n" + SOURCE.replace("<p", "\n<p", 1)
    parser = HTMLParser()
    tree = parser.parse(source)
    source_map = get_text_sources(tree)
    assert source_map.text == source.replace("\r\n", "\n")
    lead, _, _ = fragments_by_id(tree)
    for piece in source_map.for_slot(lead, tail=True):
        start = piece.span[0]
        text = source_map.text
        assert piece.position == (
            text.count("\n", 0, start) + 1,
            start - text.rfind("\n", 0, start) - 1)


def test_reparse_after_editing_the_note_keeps_cell_and_tail_values():
    parser = HTMLParser()
    tree = parser.parse(SOURCE)
    lead, cell, tail = fragments_by_id(tree)
    source_map = get_text_sources(tree)
    lead_piece, note_piece = source_map.for_slot(lead, tail=True)

    # Edit only the source range of the moved note. The two other fragments
    # display the same word but must keep their own values and ranges.
    edited_source = (
        SOURCE[:note_piece.span[0]] + "s&#97;E" + SOURCE[note_piece.span[1]:])
    reparsed = HTMLParser().parse(edited_source)
    lead2, cell2, tail2 = fragments_by_id(reparsed)

    assert lead2.tail == "leadsaE"
    assert cell2.text == "same"
    assert tail2.text == "same"

    new_map = get_text_sources(reparsed)
    new_lead_piece, new_note_piece = new_map.for_slot(lead2, tail=True)
    assert new_lead_piece.span == lead_piece.span
    assert new_note_piece.span == (
        note_piece.span[0], note_piece.span[0] + len("s&#97;E"))
    assert new_note_piece.data == "saE"
    assert new_note_piece.raw == "s&#97;E"
    (new_cell_piece,) = new_map.for_slot(cell2)
    assert new_cell_piece.span == (54, 58)
    (new_tail_piece,) = new_map.for_slot(tail2)
    assert new_tail_piece.span == (84, 88)
    assert new_cell_piece.raw == new_tail_piece.raw == "same"
    assert cell2.text == "same" and tail2.text == "same"


def test_default_module_api_still_returns_plain_trees():
    tree = parse(SOURCE)
    lead, cell, tail = fragments_by_id(tree)
    assert lead.tail == "leadsame"
    assert cell.text == "same"
    assert tail.text == "same"
    assert isinstance(tree, ElementTree.Element)


def test_fragment_and_seekable_stream_ranges_share_one_source_text():
    fragment = HTMLParser().parse_fragment(
        "<table>note<td>note</td></table>note")
    source_map = get_text_sources(fragment)
    assert len(source_map) == 3
    for piece in source_map:
        assert piece.raw == piece.data

    prefix = "<p>old</p>"
    stream = StringIO(prefix + SOURCE)
    stream.seek(len(prefix))
    tree = HTMLParser().parse(stream)
    source_map = get_text_sources(tree)
    assert source_map.text == SOURCE
    lead, _, _ = fragments_by_id(tree)
    _, note_piece = source_map.for_slot(lead, tail=True)
    assert note_piece.span == NOTE_SPAN
