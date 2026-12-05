# -*- coding: utf-8 -*-
"""Decision-driven public views of DOCX tracked revisions.

The document open platform sends Mammoth's HTML and the full-text index
to different downstream systems.  Every public exit (HTML, raw-text index,
image callbacks and the derived links those callbacks produce) must be
generated from the same decision-resolved view of the document, while the
original DOCX package and the original conversion results are retained
internally and never mutated.

Visibility is decided from the actual revision node that owns a content
node (the nearest revision markup in the ``word/document.xml`` tree) and
from the effective relationships of the resolved tree.  An image part that
is referenced by both a visible node and a withheld revision stays
available because the visible reference still resolves to it; image
parts and relationships are never removed by filename.

Review decisions (keys are ``w:id`` values)::

    "approved" / "核准" / "accept"  -> the revision is applied
    "rejected" / "退回" / "reject" -> the revision is reversed
    "pending"  / "暂缓" / ...       -> not adopted into the public view

Resolution rules for the approved-only forwarded view:

* ``w:ins`` / ``w:moveTo`` containers (inserted content):
  approved -> keep children; rejected/pending -> remove subtree.
* ``w:del`` / ``w:moveFrom`` containers (deleted content, usually with
  ``w:delText``): approved -> remove subtree; rejected/pending -> restore
  ``w:delText`` as ``w:t`` and keep the children.
* ``w:pPr/w:rPr/w:ins|w:del`` paragraph-mark revisions and
  ``w:trPr/w:ins|w:del`` row-mark revisions are toggled or applied to the
  owning paragraph/row.
* Revision nodes without a ``w:id`` or with no decision cannot be
  published automatically: :func:`publish_revision_view` raises
  :class:`UnknownRevisionIdentityError`.
"""

from __future__ import unicode_literals

import contextlib
import hashlib
import io
import zipfile
from xml.sax.saxutils import escape

import cobble

from . import documents
from . import images as images_module
from . import zips
from .docx import _find_part_paths
from .docx.office_xml import _namespaces as _office_namespaces
from .docx.relationships_xml import read_relationships_xml_element
from .docx.uris import uri_to_zip_entry_name
from .docx.xmlparser import XmlElement, XmlText, parse_xml


APPROVED = "approved"
REJECTED = "rejected"
PENDING = "pending"

_DECISION_ALIASES = {
    "approved": APPROVED,
    "approve": APPROVED,
    "accepted": APPROVED,
    "accept": APPROVED,
    "yes": APPROVED,
    "核准": APPROVED,
    "批准": APPROVED,
    "通过": APPROVED,
    "同意": APPROVED,
    "采纳": APPROVED,
    "rejected": REJECTED,
    "reject": REJECTED,
    "returned": REJECTED,
    "return": REJECTED,
    "denied": REJECTED,
    "退回": REJECTED,
    "拒绝": REJECTED,
    "驳回": REJECTED,
    "退稿": REJECTED,
    "pending": PENDING,
    "deferred": PENDING,
    "unreviewed": PENDING,
    "waiting": PENDING,
    "hold": PENDING,
    "暂缓": PENDING,
    "待审": PENDING,
    "未批准": PENDING,
    "待定": PENDING,
    "未决": PENDING,
    "挂起": PENDING,
}

_INSERTION_CONTAINER_TAGS = ("w:ins", "w:moveTo")
_DELETION_CONTAINER_TAGS = ("w:del", "w:moveFrom")
_CONTAINER_REVISION_TAGS = frozenset(
    _INSERTION_CONTAINER_TAGS + _DELETION_CONTAINER_TAGS
)

# Actions recorded on RevisionRecord and consumed by the tree transform.
ACTION_UNWRAP = "unwrap"
ACTION_REMOVE = "remove"
ACTION_RESTORE = "restore"
ACTION_KEEP = "keep"
ACTION_DROP_MARKER = "drop-marker"
ACTION_REMOVE_ROW = "remove-row"
ACTION_REMOVE_CELL = "remove-cell"
ACTION_WITHHOLD = "withhold"


class RevisionPublicationError(Exception):
    """Base class for revision-driven publication failures."""


class InvalidRevisionDecisionError(RevisionPublicationError):
    """A decision value could not be recognised."""


class UnknownRevisionIdentityError(RevisionPublicationError):
    """One or more revision nodes have no usable identity or decision."""

    def __init__(self, unresolved):
        self.unresolved = list(unresolved)
        identities = ", ".join(
            record.revision_id or "<missing w:id>"
            for record in self.unresolved
        )
        super(UnknownRevisionIdentityError, self).__init__(
            "Cannot publish the public revision view automatically; "
            "revision identity is unknown or no review decision was "
            "supplied for: {0}".format(identities)
        )


@cobble.data
class RevisionRecord(object):
    revision_id = cobble.field()
    tag = cobble.field()
    scope = cobble.field()
    family = cobble.field()
    location = cobble.field()
    author = cobble.field()
    date = cobble.field()
    decision = cobble.field()
    action = cobble.field()


@cobble.data
class ImageCallRecord(object):
    alt_text = cobble.field()
    content_type = cobble.field()
    sha256 = cobble.field()
    size = cobble.field()


@cobble.data
class ImageReferenceRecord(object):
    relationship_id = cobble.field()
    relationship_target = cobble.field()
    media_path = cobble.field()
    alt_text = cobble.field()
    family = cobble.field()
    visible_in_public = cobble.field()
    media_sha256 = cobble.field()


@cobble.data
class PublicationReport(object):
    document_part = cobble.field()
    decisions = cobble.field()
    revisions = cobble.field()
    unresolved = cobble.field()
    image_references = cobble.field()


@cobble.data
class InternalArtifacts(object):
    source_sha256 = cobble.field()
    document_xml_sha256 = cobble.field()
    html = cobble.field()
    index_text = cobble.field()
    image_calls = cobble.field()


@cobble.data
class PublicationResult(object):
    public_docx = cobble.field()
    public_html = cobble.field()
    public_index_text = cobble.field()
    public_messages = cobble.field()
    report = cobble.field()
    image_calls = cobble.field()
    internal = cobble.field()


def normalize_decision(value):
    if value is None:
        return None
    if isinstance(value, str):
        key = value.strip().lower()
    else:
        key = value
    normalized = _DECISION_ALIASES.get(key)
    if normalized is None and isinstance(value, str):
        normalized = _DECISION_ALIASES.get(value.strip())
    if normalized is None:
        raise InvalidRevisionDecisionError(
            "Unrecognised revision decision: {0!r}. Expected one of "
            "'approved', 'rejected', 'pending' (or Chinese aliases such as "
            "'核准', '退回', '暂缓')".format(value)
        )
    return normalized


class ImageCallRecorder(object):
    """Records every image converter callback while replaying bytes.

    The recorder hashes the image bytes for leakage comparison and then
    hands a re-openable replay image to the wrapped converter, so the
    wrapped converter (including platform link writers) sees the same
    bytes as a direct Mammoth conversion.
    """

    def __init__(self, converter=None):
        self._converter = converter if converter is not None else images_module.data_uri
        self.calls = []

    def __call__(self, image):
        with image.open() as image_stream:
            data = image_stream.read()
        self.calls.append(ImageCallRecord(
            alt_text=image.alt_text,
            content_type=image.content_type,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
        ))

        def reopen():
            return contextlib.closing(io.BytesIO(data))

        replay = documents.Image(
            alt_text=image.alt_text,
            content_type=image.content_type,
            open=reopen,
        )
        return self._converter(replay)


def read_docx_bytes(fileobj):
    if hasattr(fileobj, "read"):
        data = fileobj.read()
        if isinstance(data, str):
            data = data.encode("utf-8")
        return data
    return bytes(fileobj)


def parse_document_xml(document_xml):
    if isinstance(document_xml, XmlElement):
        return document_xml
    if isinstance(document_xml, str):
        document_xml = document_xml.encode("utf-8")
    return parse_xml(io.BytesIO(document_xml), _office_namespaces)


def _element_children(node):
    return [
        child for child in node.children
        if isinstance(child, XmlElement)
    ]


def _revision_attrs(element):
    attributes = element.attributes or {}
    return (
        attributes.get("w:id"),
        attributes.get("w:author"),
        attributes.get("w:date"),
    )


def _add_occurrence(occurrences, node, scope, family, location, target=None):
    revision_id, author, date = _revision_attrs(node)
    occurrences.append({
        "revision_id": revision_id,
        "tag": node.name,
        "scope": scope,
        "family": family,
        "location": location,
        "author": author,
        "date": date,
        "element": node,
        "target": target if target is not None else node,
    })


def _find_child(element, name):
    if element is None:
        return None
    return element.find_child(name)


def collect_revision_occurrences(root):
    """Return every revision node in document order.

    Revision ownership is structural: run-level ``w:ins``/``w:del``
    containers own their children, while paragraph/row/cell revision
    marks live in property elements and control the owning paragraph,
    row or cell.  Each occurrence carries the revision element itself
    and the tree element whose visibility the decision controls.
    """
    occurrences = []

    def walk(node, path, parent_tag):
        if not isinstance(node, XmlElement):
            return
        tag = node.name
        current_path = "{0}/{1}".format(path, tag) if path else tag

        if tag in _CONTAINER_REVISION_TAGS and parent_tag not in (
            "w:rPr", "w:trPr", "w:tcPr"
        ):
            family = "insert" if tag in _INSERTION_CONTAINER_TAGS else "delete"
            _add_occurrence(node=node, occurrences=occurrences,
                            scope="container", family=family,
                            location=current_path)

        if tag == "w:p":
            paragraph_properties = _find_child(node, "w:pPr")
            paragraph_mark_properties = _find_child(paragraph_properties, "w:rPr")
            for marker_tag, family in (
                ("w:ins", "insert"),
                ("w:del", "delete"),
                ("w:moveTo", "move"),
                ("w:moveFrom", "move"),
            ):
                marker = _find_child(paragraph_mark_properties, marker_tag)
                if marker is not None:
                    _add_occurrence(
                        node=marker, occurrences=occurrences,
                        scope="paragraph-mark", family=family,
                        location=current_path + "/w:pPr/w:rPr/" + marker_tag,
                    )

        if tag == "w:tr":
            row_properties = _find_child(node, "w:trPr")
            for marker_tag, family in (("w:ins", "insert"), ("w:del", "delete")):
                marker = _find_child(row_properties, marker_tag)
                if marker is not None:
                    _add_occurrence(
                        node=marker, occurrences=occurrences,
                        scope="row-mark", family=family,
                        location=current_path + "/w:trPr/" + marker_tag,
                        target=node,
                    )

        if tag == "w:tc":
            cell_properties = _find_child(node, "w:tcPr")
            for marker_tag, family in (
                ("w:cellIns", "insert"),
                ("w:cellDel", "delete"),
                ("w:cellMerge", "merge"),
            ):
                marker = _find_child(cell_properties, marker_tag)
                if marker is not None:
                    _add_occurrence(
                        node=marker, occurrences=occurrences,
                        scope="cell-mark", family=family,
                        location=current_path + "/w:tcPr/" + marker_tag,
                        target=node,
                    )

        for index, child in enumerate(_element_children(node)):
            walk(child, "{0}[{1}]".format(current_path, index), tag)

    walk(root, "", None)
    return occurrences


def plan_action(scope, family, decision):
    if decision is None:
        return ACTION_WITHHOLD
    if scope == "container":
        if decision == APPROVED:
            return ACTION_UNWRAP if family == "insert" else ACTION_REMOVE
        if decision == REJECTED:
            return ACTION_REMOVE if family == "insert" else ACTION_RESTORE
        # Pending revisions are not adopted: inserted material is held
        # back; a proposed deletion is not applied so base content stays.
        return ACTION_REMOVE if family == "insert" else ACTION_RESTORE
    if scope == "paragraph-mark":
        if decision == APPROVED:
            return ACTION_KEEP
        return ACTION_DROP_MARKER
    if scope == "row-mark":
        if family == "delete":
            return ACTION_KEEP if decision == APPROVED else ACTION_DROP_MARKER
        return ACTION_KEEP if decision == APPROVED else ACTION_REMOVE_ROW
    if scope == "cell-mark":
        if family == "delete":
            return ACTION_KEEP if decision == APPROVED else ACTION_DROP_MARKER
        if family == "insert":
            return ACTION_KEEP if decision == APPROVED else ACTION_REMOVE_CELL
        return ACTION_KEEP
    return ACTION_KEEP


def resolve_tree(root, decisions, strict_identity=True):
    """Resolve a parsed ``word/document.xml`` tree against decisions.

    Returns ``(resolved_root, records, unresolved)``.  When
    ``strict_identity`` is true (the platform default), an unresolved
    revision raises :class:`UnknownRevisionIdentityError`.  When false,
    unidentified revision content is withheld by the transform.
    """
    normalized_decisions = {}
    for revision_id, decision in (decisions or {}).items():
        normalized_decisions[revision_id] = normalize_decision(decision)

    occurrences = collect_revision_occurrences(root)
    records = []
    unresolved = []
    action_by_target = {}

    for occurrence in occurrences:
        revision_id = occurrence["revision_id"]
        decision = normalized_decisions.get(revision_id) if revision_id else None
        record = RevisionRecord(
            revision_id=revision_id,
            tag=occurrence["tag"],
            scope=occurrence["scope"],
            family=occurrence["family"],
            location=occurrence["location"],
            author=occurrence["author"],
            date=occurrence["date"],
            decision=decision,
            action=None,
        )
        records.append(record)

        if not revision_id or decision is None:
            unresolved.append(record)
            if not strict_identity:
                # Safe-preview withholding acts on the revision node
                # itself; owning rows/cells are handled by their own
                # marker semantics below.
                action_by_target[id(occurrence["element"])] = ACTION_WITHHOLD
                record.action = ACTION_WITHHOLD
            continue

        action = plan_action(occurrence["scope"], occurrence["family"], decision)
        if action in (ACTION_REMOVE_ROW, ACTION_REMOVE_CELL):
            key_element = occurrence["target"]
        else:
            key_element = occurrence["element"]
        action_by_target[id(key_element)] = action
        record.action = action

    if unresolved and strict_identity:
        raise UnknownRevisionIdentityError(unresolved)

    context = _ResolveContext(action_by_target)
    resolved_children = _transform_children(root.children, context, parent_tag=None)
    resolved_root = XmlElement(root.name, dict(root.attributes), resolved_children)
    _strip_xmlns_attributes(resolved_root)
    return resolved_root, records, unresolved


class _ResolveContext(object):
    def __init__(self, action_by_target):
        self.action_by_target = action_by_target


def _strip_xmlns_attributes(node):
    if isinstance(node, XmlElement):
        node.attributes = {
            key: value for key, value in (node.attributes or {}).items()
            if not key.startswith("xmlns")
        }
        for child in node.children:
            _strip_xmlns_attributes(child)


def _transform_children(children, context, parent_tag, restore_deleted=False):
    result = []
    for child in children:
        result.extend(_transform_node(
            child,
            context,
            parent_tag=parent_tag,
            restore_deleted=restore_deleted,
        ))
    return result


def _transform_node(node, context, parent_tag, restore_deleted):
    if isinstance(node, XmlText):
        return [XmlText(node.value)]

    action = context.action_by_target.get(id(node))
    tag = node.name

    if action == ACTION_REMOVE or action == ACTION_REMOVE_ROW or action == ACTION_REMOVE_CELL:
        return []

    if action == ACTION_DROP_MARKER:
        return []

    if action == ACTION_UNWRAP:
        return _transform_children(
            node.children, context, parent_tag=tag, restore_deleted=False
        )

    if action == ACTION_RESTORE:
        return _transform_children(
            node.children, context, parent_tag=tag, restore_deleted=True
        )

    if action == ACTION_WITHHOLD:
        # Fail-closed preview for an unidentified revision: hide the
        # revision's own subtree.  Property markers are left untouched so
        # native Mammoth semantics still apply.
        if tag in _CONTAINER_REVISION_TAGS:
            return []

    if restore_deleted and tag == "w:delText":
        return [XmlElement(
            "w:t",
            dict(node.attributes or {}),
            _transform_children(
                node.children, context, parent_tag=tag, restore_deleted=True
            ),
        )]

    new_children = _transform_children(
        node.children, context, parent_tag=tag, restore_deleted=restore_deleted
    )
    return [XmlElement(tag, dict(node.attributes or {}), new_children)]


_XML_NAMESPACE_URI = "http://www.w3.org/XML/1998/namespace"


def serialize_xml(root):
    """Serialize the cobble XML model back to UTF-8 XML bytes.

    The parser represents namespaces not present in the prefix table as
    ``{uri}local`` names and drops xmlns declarations.  This serializer
    renders those names back to prefixed names and re-declares the
    required namespaces on the root element.  The reserved ``xml``
    prefix is used for the XML namespace and never declared explicitly.
    """
    serializer = _XmlSerializer()
    serializer.collect(root)
    serializer.assign_prefixes()
    return serializer.serialize(root)


class _XmlSerializer(object):
    def __init__(self):
        self.uri_to_prefix = {}
        self.declarations = {}
        self.used_prefixes = set()
        self.braced_uris = set()

    @staticmethod
    def split_name(name):
        if name.startswith("{") and "}" in name:
            uri, local = name[1:].split("}", 1)
            return uri, local, None
        if ":" in name:
            prefix, local = name.split(":", 1)
            return None, local, prefix
        return None, name, None

    def collect(self, node):
        if isinstance(node, XmlText):
            return
        names = [node.name] + list((node.attributes or {}).keys())
        for name in names:
            uri, _local, prefix = self.split_name(name)
            if uri is not None:
                if uri == _XML_NAMESPACE_URI:
                    self.uri_to_prefix[uri] = "xml"
                else:
                    self.braced_uris.add(uri)
            elif prefix is not None:
                self.used_prefixes.add(prefix)
        for child in node.children:
            self.collect(child)

    def assign_prefixes(self):
        canonical_prefixes = {}
        for prefix, uri in _office_namespaces:
            canonical_prefixes.setdefault(prefix, uri)

        for prefix in sorted(self.used_prefixes):
            uri = canonical_prefixes.get(prefix)
            if uri is not None and uri not in self.uri_to_prefix:
                self.uri_to_prefix[uri] = prefix
                self.declarations[prefix] = uri

        generated_counter = 1
        for uri in sorted(self.braced_uris):
            if uri in self.uri_to_prefix:
                continue
            while True:
                prefix = "ns{0}".format(generated_counter)
                generated_counter += 1
                if prefix not in self.used_prefixes and prefix not in self.declarations:
                    break
            self.uri_to_prefix[uri] = prefix
            self.declarations[prefix] = uri

    def render_name(self, name):
        uri, local, _prefix = self.split_name(name)
        if uri is not None:
            prefix = self.uri_to_prefix.get(uri)
            if prefix is not None:
                return "{0}:{1}".format(prefix, local)
        return name

    def serialize(self, root):
        root_attributes = dict(root.attributes or {})
        for prefix, uri in self.declarations.items():
            root_attributes["xmlns:{0}".format(prefix)] = uri
        body = self.element(root, root_attributes, is_root=True)
        declaration = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        return (declaration + body).encode("utf-8")

    def element(self, node, attributes=None, is_root=False):
        if isinstance(node, XmlText):
            return escape(node.value)

        if not is_root:
            attributes = node.attributes or {}

        rendered_attributes = []
        for key, value in attributes.items():
            rendered_attributes.append(
                ' {0}="{1}"'.format(
                    self.render_name(key),
                    escape(str(value), {'"': "&quot;"}),
                )
            )
        attribute_text = "".join(rendered_attributes)
        tag = self.render_name(node.name)

        if not node.children:
            return "<{0}{1}/>".format(tag, attribute_text)

        child_text = "".join(self.element(child) for child in node.children)
        return "<{0}{1}>{2}</{0}>".format(tag, attribute_text, child_text)


def resolve_document_xml(document_xml, decisions, strict_identity=True):
    """Parse, resolve and serialize a ``word/document.xml`` part.

    Returns ``(resolved_xml_bytes, records, unresolved)``.
    """
    root = parse_document_xml(document_xml)
    resolved_root, records, unresolved = resolve_tree(
        root, decisions, strict_identity=strict_identity
    )
    return serialize_xml(resolved_root), records, unresolved


def _find_main_document_part(zip_handle):
    part_paths = _find_part_paths(zip_handle)
    return part_paths.main_document


def _relationships_part_for(document_part):
    dirname, basename = zips.split_path(document_part)
    return zips.join_path(dirname, "_rels", basename + ".rels")


def _open_relationships(zip_handle, relationships_part):
    from .docx.office_xml import read as read_office_xml
    from .docx.relationships_xml import Relationships

    if not zip_handle.exists(relationships_part):
        return Relationships.EMPTY
    with zip_handle.open(relationships_part) as relationship_file:
        root = read_office_xml(relationship_file)
    return read_relationships_xml_element(root)


def _iter_elements(root):
    if isinstance(root, XmlText):
        return
    yield root
    for child in root.children:
        if isinstance(child, XmlElement):
            for descendant in _iter_elements(child):
                yield descendant


def _collect_image_references(root, relationships):
    references = []
    for element in _iter_elements(root):
        tag = element.name
        if tag == "a:blip":
            embed_id = element.attributes.get("r:embed")
            link_id = element.attributes.get("r:link")
            relationship_id = embed_id or link_id
            if relationship_id is None:
                continue
            references.append(_make_image_reference(
                relationship_id, relationships, alt_text=None, family="drawing"
            ))
        elif tag == "v:imagedata":
            relationship_id = element.attributes.get("r:id")
            if relationship_id is None:
                continue
            references.append(_make_image_reference(
                relationship_id,
                relationships,
                alt_text=element.attributes.get("o:title"),
                family="vml",
            ))
    return references


def _make_image_reference(relationship_id, relationships, alt_text, family):
    target = relationships.find_target_by_relationship_id(relationship_id)
    media_path = uri_to_zip_entry_name("word", target)
    return ImageReferenceRecord(
        relationship_id=relationship_id,
        relationship_target=target,
        media_path=media_path,
        alt_text=alt_text,
        family=family,
        visible_in_public=False,
        media_sha256=None,
    )


def _hash_zip_entry(zip_file, name):
    try:
        data = zip_file.read(name)
    except KeyError:
        return None
    return hashlib.sha256(data).hexdigest()


def _rewrite_docx(original_bytes, document_part, resolved_document_xml):
    source = zipfile.ZipFile(io.BytesIO(original_bytes), "r")
    destination_buffer = io.BytesIO()
    destination = zipfile.ZipFile(destination_buffer, "w", zipfile.ZIP_DEFLATED)
    try:
        for info in source.infolist():
            data = source.read(info.filename)
            if info.filename == document_part:
                data = resolved_document_xml
            destination.writestr(info, data)
    finally:
        destination.close()
        source.close()
    return destination_buffer.getvalue()


def _run_html(docx_bytes, convert_image, style_map, id_prefix):
    import mammoth

    kwargs = {"convert_image": convert_image}
    if style_map is not None:
        kwargs["style_map"] = style_map
    if id_prefix is not None:
        kwargs["id_prefix"] = id_prefix
    return mammoth.convert_to_html(io.BytesIO(docx_bytes), **kwargs)


def _run_index(docx_bytes):
    from .docx import read as read_docx
    from .raw_text import extract_raw_text_from_element

    return read_docx(io.BytesIO(docx_bytes)).map(
        extract_raw_text_from_element
    )


def publish_revision_view(
    fileobj,
    decisions,
    *,
    convert_image=None,
    style_map=None,
    id_prefix=None,
    strict_identity=True,
):
    """Build the decision-resolved public view and run every public exit.

    The original bytes are only read; the caller's file object is never
    written.  The returned :class:`PublicationResult` carries the public
    DOCX/HTML/index/callbacks plus the retained internal baseline
    conversion and an audit report.
    """
    original_bytes = read_docx_bytes(fileobj)
    source_sha256 = hashlib.sha256(original_bytes).hexdigest()

    zip_handle = zips.open_zip(io.BytesIO(original_bytes), "r")
    source_zip = zipfile.ZipFile(io.BytesIO(original_bytes), "r")
    try:
        document_part = _find_main_document_part(zip_handle)
        document_xml = source_zip.read(document_part)
        document_xml_sha256 = hashlib.sha256(document_xml).hexdigest()

        root = parse_document_xml(document_xml)
        resolved_root, records, unresolved = resolve_tree(
            root, decisions, strict_identity=strict_identity
        )
        resolved_document_xml = serialize_xml(resolved_root)

        relationships_part = _relationships_part_for(document_part)
        relationships = _open_relationships(zip_handle, relationships_part)

        original_references = _collect_image_references(root, relationships)
        public_references = _collect_image_references(resolved_root, relationships)
        public_relationship_ids = {
            reference.relationship_id for reference in public_references
        }

        media_hashes = {}
        for reference in original_references + public_references:
            if reference.media_path not in media_hashes:
                media_hashes[reference.media_path] = _hash_zip_entry(
                    source_zip, reference.media_path
                )

        image_references = []
        for reference in original_references:
            image_references.append(ImageReferenceRecord(
                relationship_id=reference.relationship_id,
                relationship_target=reference.relationship_target,
                media_path=reference.media_path,
                alt_text=reference.alt_text,
                family=reference.family,
                visible_in_public=(
                    reference.relationship_id in public_relationship_ids
                ),
                media_sha256=media_hashes.get(reference.media_path),
            ))

        public_docx = _rewrite_docx(original_bytes, document_part, resolved_document_xml)
    finally:
        source_zip.close()
        zip_handle.__exit__(None, None, None)

    public_recorder = ImageCallRecorder(convert_image)
    public_html_result = _run_html(
        public_docx,
        convert_image=public_recorder,
        style_map=style_map,
        id_prefix=id_prefix,
    )
    public_index_result = _run_index(public_docx)

    internal_recorder = ImageCallRecorder(images_module.data_uri)
    internal_html_result = _run_html(
        original_bytes,
        convert_image=internal_recorder,
        style_map=style_map,
        id_prefix=id_prefix,
    )
    internal_index_result = _run_index(original_bytes)

    report = PublicationReport(
        document_part=document_part,
        decisions=dict(decisions or {}),
        revisions=records,
        unresolved=unresolved,
        image_references=image_references,
    )
    internal = InternalArtifacts(
        source_sha256=source_sha256,
        document_xml_sha256=document_xml_sha256,
        html=internal_html_result.value,
        index_text=internal_index_result.value,
        image_calls=internal_recorder.calls,
    )

    messages = list(public_html_result.messages) + list(public_index_result.messages)
    return PublicationResult(
        public_docx=public_docx,
        public_html=public_html_result.value,
        public_index_text=public_index_result.value,
        public_messages=messages,
        report=report,
        image_calls=public_recorder.calls,
        internal=internal,
    )
