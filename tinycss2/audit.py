"""Audit where each property declaration lives and whether it is approved.

The functions in this module walk the rules produced by the rest of
:mod:`tinycss2` and report, for every property declaration, the full block
path that contains it.  When the same declaration is written in more than one
style block, each copy is reported separately with its own path, so the copy
that actually carries an approval (as opposed to a preview-only copy) can be
identified.

A declaration is considered *approved* unless one of its ancestor at-rules is
restricted to previews.  :func:`is_preview_at_rule` defines this policy: an
``@media`` rule whose prelude contains a ``preview`` media feature only
authorizes its descendants for preview, never for production.

"""

from .ast import AtRule, Declaration, QualifiedRule
from .parser import parse_blocks_contents, parse_stylesheet
from .serializer import serialize
from .tokenizer import parse_component_value_list


def _clean_text(nodes):
    """Serialize component values and normalize surrounding whitespace."""
    return serialize(nodes).strip()


def _contains_preview_ident(nodes):
    """Return True if the component values contain a ``preview`` identifier."""
    for node in nodes:
        node_type = node.type
        if node_type == 'ident' and node.lower_value == 'preview':
            return True
        if node_type == 'function':
            if _contains_preview_ident(node.arguments):
                return True
        elif node_type in ('() block', '[] block', '{} block'):
            if _contains_preview_ident(node.content):
                return True
    return False


def is_preview_at_rule(rule):
    """Check whether an at-rule only authorizes its content for preview.

    :type rule: :class:`~tinycss2.ast.Node`
    :param rule: A node from a parsed stylesheet.
    :returns:
        :obj:`True` for an ``@media`` rule whose prelude contains a
        ``preview`` media feature (for example ``@media preview``),
        :obj:`False` for every other node.

    Only conditional at-rules can restrict their content.  Qualified rules
    and at-rules other than ``@media`` never impose a preview restriction, so
    declarations nested in them keep the approval state of their ancestors.

    """
    return (
        isinstance(rule, AtRule)
        and rule.lower_at_keyword == 'media'
        and _contains_preview_ident(rule.prelude))


class PathEntry:
    """One block in the ancestry chain of a declaration.

    .. attribute:: kind

        ``'at-rule'`` for an :class:`~tinycss2.ast.AtRule` or
        ``'qualified-rule'`` for a :class:`~tinycss2.ast.QualifiedRule`.

    .. attribute:: selector

        The serialized prelude of a qualified rule, stripped of surrounding
        whitespace.  This is the selector of a style rule.  It is
        :obj:`None` for at-rule entries.

    .. attribute:: at_keyword

        The at-keyword (without the leading ``@``) of an at-rule entry,
        or :obj:`None` for qualified rule entries.

    .. attribute:: prelude

        The serialized prelude of an at-rule, stripped of surrounding
        whitespace (for example ``preview`` for ``@media preview``), or
        :obj:`None` for qualified rule entries.

    """

    __slots__ = ['at_keyword', 'kind', 'prelude', 'selector']

    def __init__(self, kind, selector=None, at_keyword=None, prelude=None):
        self.kind = kind
        self.selector = selector
        self.at_keyword = at_keyword
        self.prelude = prelude

    @classmethod
    def from_rule(cls, rule):
        if isinstance(rule, QualifiedRule):
            return cls('qualified-rule', selector=_clean_text(rule.prelude))
        return cls(
            'at-rule',
            at_keyword=rule.at_keyword,
            prelude=_clean_text(rule.prelude))

    @property
    def label(self):
        """Human-readable description of the block."""
        if self.kind == 'qualified-rule':
            return self.selector
        prelude = f' {self.prelude}' if self.prelude else ''
        return f'@{self.at_keyword}{prelude}'

    def __repr__(self):
        return f'<PathEntry {self.label}>'

    def __eq__(self, other):
        if not isinstance(other, PathEntry):
            return NotImplemented
        return (
            self.kind == other.kind
            and self.selector == other.selector
            and self.at_keyword == other.at_keyword
            and self.prelude == other.prelude)

    def __hash__(self):
        return hash((self.kind, self.selector, self.at_keyword, self.prelude))


class DeclarationRecord:
    """A declaration together with the block path that contains it.

    .. attribute:: name

        The (unescaped) property name.

    .. attribute:: lower_name

        The property name normalized to ASCII lower case.

    .. attribute:: value

        The serialized declaration value, stripped of surrounding
        whitespace.

    .. attribute:: important

        :obj:`True` when the declaration carries an ``!important`` marker.

    .. attribute:: path

        A tuple of :class:`PathEntry`, from the outermost block to the style
        rule directly containing the declaration.

    .. attribute:: approved

        :obj:`True` when no ancestor at-rule is preview-only, :obj:`False`
        when the declaration is only authorized for preview.

    .. attribute:: inherited_from

        A tuple of selector strings, from the outermost style rule to the one
        directly containing the declaration.  It records the normal
        inheritance context the declaration applies to.

    .. attribute:: source_line

        The 1-based line of the declaration in the parsed source.

    .. attribute:: source_column

        The 1-based column of the declaration in the parsed source.

    """

    __slots__ = [
        'approved', 'important', 'inherited_from', 'lower_name', 'name',
        'path', 'source_column', 'source_line', 'value']

    def __init__(self, declaration, path, approved, inherited_from):
        self.name = declaration.name
        self.lower_name = declaration.lower_name
        self.value = _clean_text(declaration.value)
        self.important = declaration.important
        self.path = tuple(path)
        self.approved = approved
        self.inherited_from = tuple(inherited_from)
        self.source_line = declaration.source_line
        self.source_column = declaration.source_column

    @property
    def key(self):
        """Identity of the declaration, ignoring where it is written."""
        return (self.lower_name, self.value, self.important)

    @property
    def path_text(self):
        """The approval path rendered as ``outer > inner`` selectors/rules."""
        return ' > '.join(entry.label for entry in self.path)

    def __repr__(self):
        state = 'approved' if self.approved else 'preview-only'
        return f'<DeclarationRecord {self.name}: {self.value} [{state}]>'


def _walk_block(content, path, approved, inherited_from, records):
    """Parse a block's content and collect the declarations it contains."""
    for node in parse_blocks_contents(content):
        if isinstance(node, QualifiedRule):
            entry = PathEntry.from_rule(node)
            child_inheritance = (*inherited_from, entry.selector)
            _walk_block(
                node.content, (*path, entry), approved,
                child_inheritance, records)
        elif isinstance(node, AtRule):
            entry = PathEntry.from_rule(node)
            child_approved = approved and not is_preview_at_rule(node)
            if node.content is not None:
                _walk_block(
                    node.content, (*path, entry), child_approved,
                    inherited_from, records)
        elif isinstance(node, Declaration):
            records.append(
                DeclarationRecord(node, path, approved, inherited_from))


def audit_stylesheet(css, skip_whitespace=True):
    """Audit every declaration reachable from a stylesheet.

    :type css: :obj:`str` or :term:`iterable`
    :param css:
        A CSS stylesheet string, or the rule list returned by
        :func:`~tinycss2.parse_stylesheet`.
    :type skip_whitespace: :obj:`bool`
    :param skip_whitespace: Ignore top-level whitespace when parsing strings.
    :returns: A list of :class:`DeclarationRecord`, in source order.

    The block path of each record is built from the real stylesheet and from
    the contents of every nested block, so a declaration repeated in several
    blocks gets one record per location.  A record is marked preview-only as
    soon as any ancestor ``@media`` rule is restricted to preview.

    """
    if isinstance(css, str):
        rules = parse_stylesheet(
            css, skip_comments=False, skip_whitespace=skip_whitespace)
    else:
        rules = list(css)
    records = []
    for rule in rules:
        if isinstance(rule, QualifiedRule):
            entry = PathEntry.from_rule(rule)
            _walk_block(
                rule.content, (entry,), True, (entry.selector,), records)
        elif isinstance(rule, AtRule):
            entry = PathEntry.from_rule(rule)
            approved = not is_preview_at_rule(rule)
            if rule.content is not None:
                _walk_block(
                    rule.content, (entry,), approved, (), records)
    return records


def group_identical_declarations(records):
    """Group records that carry the same property declaration.

    :type records: :term:`iterable` of :class:`DeclarationRecord`
    :param records: The records produced by :func:`audit_stylesheet`.
    :returns:
        A list of ``(key, group)`` pairs in first-seen order, where ``key``
        is a ``(lower_name, value, important)`` tuple and ``group`` is the
        list of :class:`DeclarationRecord` sharing that declaration.

    Only groups containing more than one location are returned, so the result
    focuses on declarations written in several blocks.  Each member keeps its
    own approval path and state, making the approved copy distinguishable
    from preview-only copies.

    """
    groups = {}
    order = []
    for record in records:
        if record.key not in groups:
            groups[record.key] = []
            order.append(record.key)
        groups[record.key].append(record)
    return [(key, groups[key]) for key in order if len(groups[key]) > 1]


def _same_path(left, right):
    if len(left) != len(right):
        return False
    return all(a == b for a, b in zip(left, right))


class CrossCheck:
    """Result of re-parsing a stylesheet and matching records back.

    .. attribute:: records

        The records produced from the re-parsed stylesheet.

    .. attribute:: matches

        A list of ``(original, reparsed)`` :class:`DeclarationRecord` pairs,
        in the order of the original records.

    .. attribute:: unmatched

        Original records that could not be located after re-parsing.

    .. attribute:: paths_consistent

        :obj:`True` when every matched pair keeps the same block path.

    .. attribute:: positions_consistent

        :obj:`True` when every matched pair also keeps the same source line
        and column.

    """

    __slots__ = [
        'matches', 'original', 'paths_consistent', 'positions_consistent',
        'records', 'unmatched']

    def __init__(self, original, records, matches, unmatched):
        self.records = records
        self.matches = matches
        self.unmatched = unmatched
        self.original = original
        self.paths_consistent = bool(matches) and all(
            _same_path(left.path, right.path)
            for left, right in matches)
        self.positions_consistent = bool(matches) and all(
            left.source_line == right.source_line
            and left.source_column == right.source_column
            for left, right in matches)

    @property
    def all_matched(self):
        """True when every original record was found after re-parsing."""
        return not self.unmatched and len(self.matches) == len(self.original)

    def __repr__(self):
        return (
            f'<CrossCheck matched={len(self.matches)} '
            f'unmatched={len(self.unmatched)} '
            f'paths_consistent={self.paths_consistent}>')


def _match_records(original, reparsed):
    """Pair records with the same declaration and block path, in order."""
    available = list(reparsed)
    matches = []
    unmatched = []
    for record in original:
        for index, candidate in enumerate(available):
            if (candidate.key == record.key
                    and _same_path(candidate.path, record.path)):
                matches.append((record, available.pop(index)))
                break
        else:
            unmatched.append(record)
    return matches, unmatched


def verify_round_trip(records, css):
    """Serialize, re-parse and match each record back to its location.

    :type records: :term:`iterable` of :class:`DeclarationRecord`
    :param records: The records being verified.
    :type css: :obj:`str`
    :param css:
        The stylesheet the records were audited from.  It is parsed again to
        confirm that the written approval paths still resolve.
    :returns: A :class:`CrossCheck`.

    """
    original = list(records)
    reparsed = audit_stylesheet(css)
    matches, unmatched = _match_records(original, reparsed)
    return CrossCheck(original, reparsed, matches, unmatched)


def strip_comments(css):
    """Remove every CSS comment while preserving the rules and declarations."""
    return serialize(parse_component_value_list(css, skip_comments=True))


def verify_without_comments(records, css):
    """Re-audit after stripping comments and locate every record again.

    :type records: :term:`iterable` of :class:`DeclarationRecord`
    :param records: The records being verified.
    :type css: :obj:`str`
    :param css: The stylesheet to audit after removing its comments.
    :returns: A :class:`CrossCheck`.

    Comments are presentational only, so removing them must not change which
    block a declaration belongs to.  Paths are matched by rule ancestry rather
    than source coordinates, which keeps every declaration traceable even
    though removing comments shifts line numbers.

    """
    original = list(records)
    without_comments = strip_comments(css)
    reparsed = audit_stylesheet(without_comments)
    matches, unmatched = _match_records(original, reparsed)
    return CrossCheck(original, reparsed, matches, unmatched)
