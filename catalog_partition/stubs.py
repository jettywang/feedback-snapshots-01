"""Deliberately broken segment reader used as a regression target.

:func:`naive_prefix_stream` reproduces the task's counterexample mistake:

* it reads raw qualified names through a non-namespace SAX driver, so it sees
  lexical prefixes (``cat:entry``) instead of expanded Clark names;
* it applies a prefix-only admission table learned from the first block and
  never consults the namespace URI a prefix is legally bound to in a later
  block;
* it delivers an entry at its ``start`` event, before the field children are
  parsed, so every delivered record lacks its field values.

On the canonical catalog the prefix ``cat`` is reused by beta under a new
namespace; this stub therefore wrongly admits beta's ``cat:entry`` items
(B-301, B-303), wrongly drops beta's admitted ``cat:listing`` (B-302), and
reports empty fields for everything.  The comparator in
:mod:`catalog_partition.compare` must name each of these divergences.
"""
from __future__ import annotations

from typing import Any, Dict, List, Union

from xml.sax.handler import ContentHandler

from defusedxml.sax import parseString

from .ingest import read_bytes
from .model import Delivery
from .policy import split_clark

# Prefix-only shortcut table: exactly the kind of rule that treats a display
# prefix as the permission scope.  It has no per-partition namespace check.
NAIVE_PREFIX_ADMISSION: Dict[str, frozenset] = {
    "cat": frozenset(("entry",)),
    "com": frozenset(("entry", "shared")),
}


class _PrefixEarlyHandler(ContentHandler):
    def __init__(self) -> None:
        super().__init__()
        self.records: List[Delivery] = []
        self._qname_stack: List[str] = []
        self._prefix_namespaces: Dict[str, str] = {}
        self._current_partition: str = ""
        self._current_block_id: str = ""

    def startElement(self, name: str, attrs: Any) -> None:
        attributes = dict(attrs)
        parent_qname = self._qname_stack[-1] if self._qname_stack else None

        if name == "block":
            self._current_partition = attributes.get("partition", "")
            self._current_block_id = attributes.get("id", "")
            self._prefix_namespaces = {
                key[len("xmlns:"):]: value
                for key, value in attributes.items()
                if key.startswith("xmlns:")
            }
        elif parent_qname == "block":
            prefix, separator, local_name = name.partition(":")
            if separator and local_name in NAIVE_PREFIX_ADMISSION.get(prefix, frozenset()):
                namespace = self._prefix_namespaces.get(prefix)
                expanded_name = (
                    "{%s}%s" % (namespace, local_name) if namespace else name
                )
                namespace_part, _ = split_clark(expanded_name)
                # Bug: snapshot at start -- child field text is not read yet.
                self.records.append(
                    Delivery(
                        sequence=len(self.records) + 1,
                        partition_id=self._current_partition,
                        block_id=self._current_block_id,
                        entry_id=attributes.get("id", ""),
                        name=expanded_name,
                        namespace=namespace_part,
                        local_name=local_name,
                        fields={},
                    )
                )

        self._qname_stack.append(name)

    def endElement(self, name: str) -> None:
        if self._qname_stack and self._qname_stack[-1] == name:
            self._qname_stack.pop()
        if name == "block":
            self._current_partition = ""
            self._current_block_id = ""
            self._prefix_namespaces = {}


def naive_prefix_stream(source: Union[bytes, bytearray, Any]) -> List[Delivery]:
    """Run the deliberately prefix-based, early-delivery segment reader."""
    handler = _PrefixEarlyHandler()
    parseString(read_bytes(source), handler)
    return handler.records
