import re

# Provenance kinds.
# 'token': the chunk was produced by serializing an actual input node, which
#          carries a source_line / source_column pointing at the original mark.
# 'synthetic': the chunk does not come from any input node. It was written by
#          the serializer itself to preserve CSS semantics once comments are
#          stripped (a separator between adjacent marks, or a declaration ';').
ORIGIN_TOKEN = 'token'
ORIGIN_SYNTHETIC = 'synthetic'


class Provenance:
    """Origin of a single contiguous chunk of serialized output.

    .. attribute:: text

        The exact substring written to the serialized output.

    .. attribute:: start

        Character offset of :attr:`text` within the full serialized string.

    .. attribute:: end

        Character offset just past :attr:`text`, so ``text == output[start:end]``.

    .. attribute:: origin

        Either :data:`ORIGIN_TOKEN` (the chunk serializes an actual input node)
        or :data:`ORIGIN_SYNTHETIC` (the serializer inserted the chunk to keep
        the round-trip unambiguous).

    .. attribute:: node

        The input :class:`~tinycss2.ast.Node` the chunk comes from, or
        :obj:`None` for synthetic chunks.

    .. attribute:: reason

        For synthetic chunks, why the separator was required:
        ``'bad-pair'`` for a ``/**/`` comment separator,
        ``'backslash-newline'`` for an inserted ``\\n``,
        ``'declaration-semicolon'`` for an inserted ``;``.
        :obj:`None` for token chunks.

    .. attribute:: source_line / source_column

        Location of the originating node in the original CSS source, or
        :obj:`None` for synthetic chunks (they have no original mark).

    """

    __slots__ = (
        'text', 'start', 'end', 'origin', 'node', 'reason',
        'source_line', 'source_column')

    def __init__(self, text, start, end, origin, node=None, reason=None,
                 source_line=None, source_column=None):
        self.text = text
        self.start = start
        self.end = end
        self.origin = origin
        self.node = node
        self.reason = reason
        self.source_line = source_line
        self.source_column = source_column

    def __repr__(self):
        if self.origin == ORIGIN_TOKEN:
            return ('<Provenance token {self.text!r} @{start}-{end} '
                    'from line {line} col {col}>').format(
                        self=self, start=self.start, end=self.end,
                        line=self.source_line, col=self.source_column)
        return ('<Provenance synthetic {self.text!r} @{start}-{end} '
                'reason={reason}>').format(
                    self=self, start=self.start, end=self.end,
                    reason=self.reason)


class _ProvenanceTracker:
    """Collects every chunk the serializer writes and records its origin.

    The tracker is what makes the boundary explicit once comments have been
    stripped: each chunk is either attributed to the node that produced it
    (with its original source location) or flagged as a synthetic separator
    that has no originating mark of its own.

    """

    def __init__(self):
        self.records = []
        self._offset = 0

    def write_token(self, node, text):
        start = self._offset
        end = start + len(text)
        self.records.append(Provenance(
            text, start, end, ORIGIN_TOKEN, node=node,
            source_line=node.source_line,
            source_column=node.source_column))
        self._offset = end

    def write_synthetic(self, text, reason):
        start = self._offset
        end = start + len(text)
        self.records.append(Provenance(
            text, start, end, ORIGIN_SYNTHETIC, reason=reason))
        self._offset = end

    @property
    def output(self):
        return ''.join(record.text for record in self.records)


def serialize(nodes):
    """Serialize nodes to CSS syntax.

    This should be used for :term:`component values`
    instead of just :meth:`tinycss2.ast.Node.serialize` on each node
    as it takes care of corner cases such as ``;`` between declarations,
    and consecutive identifiers
    that would otherwise parse back as the same token.

    :type nodes: :term:`iterable`
    :param nodes: An iterable of :class:`tinycss2.ast.Node` objects.
    :returns: A :obj:`string <str>` representing the nodes.

    """
    chunks = []
    _serialize_to(nodes, chunks.append)
    return ''.join(chunks)


def serialize_with_provenance(nodes):
    """Serialize nodes and return the output together with its provenance.

    This is the source-tracking counterpart of :func:`serialize`. It runs the
    exact same serialization, but additionally records, for every contiguous
    chunk of the output, whether it comes from an actual input node
    (:data:`ORIGIN_TOKEN`, carrying the node's original ``source_line`` and
    ``source_column``) or was inserted by the serializer to keep the result
    unambiguous after comments are removed (:data:`ORIGIN_SYNTHETIC`).

    :type nodes: :term:`iterable`
    :param nodes: An iterable of :class:`tinycss2.ast.Node` objects.
    :returns:
        A ``(output, provenance)`` tuple where ``output`` is the serialized
        :obj:`str` (identical to :func:`serialize`) and ``provenance`` is a
        list of :class:`Provenance` objects whose spans tile ``output``.

    """
    tracker = _ProvenanceTracker()
    # With a tracker, every chunk is recorded through the tracker itself. The
    # plain write callback only has to accept and discard so that node and
    # container methods can keep calling write() unchanged.
    _serialize_to(nodes, lambda _chunk: None, tracker=tracker)
    return tracker.output, list(tracker.records)


def serialize_identifier(value):
    """Serialize any string as a CSS identifier

    :type value: :obj:`str`
    :param value: A string representing a CSS value.
    :returns:
        A :obj:`string <str>` that would parse as an
        :class:`tinycss2.ast.IdentToken` whose
        :attr:`tinycss2.ast.IdentToken.value` attribute equals the passed
        ``value`` argument.

    """
    if value == '-':
        return r'\-'

    if value[:2] == '--':
        return '--' + serialize_name(value[2:])

    if value[0] == '-':
        result = '-'
        value = value[1:]
    else:
        result = ''
    c = value[0]
    result += (
        c if c in ('abcdefghijklmnopqrstuvwxyz_'
                   'ABCDEFGHIJKLMNOPQRSTUVWXYZ') or ord(c) > 0x7F else
        r'\A ' if c == '\n' else
        r'\D ' if c == '\r' else
        r'\C ' if c == '\f' else
        '\\%X ' % ord(c) if c in '0123456789' else
        '\\' + c
    )
    result += serialize_name(value[1:])
    return result


def serialize_name(value):
    return ''.join(
        c if c in ('abcdefghijklmnopqrstuvwxyz-_0123456789'
                   'ABCDEFGHIJKLMNOPQRSTUVWXYZ') or ord(c) > 0x7F else
        r'\A ' if c == '\n' else
        r'\D ' if c == '\r' else
        r'\C ' if c == '\f' else
        '\\' + c
        for c in value
    )


_replacement_string_value = {
    '"': r'\"',
    '\\': r'\\',
    '\n': r'\A ',
    '\r': r'\D ',
    '\f': r'\C ',
}
_re_string_value = ''.join(re.escape(char) for char in _replacement_string_value)
_re_string_value = re.compile(f'[{_re_string_value}]', re.MULTILINE)
def _serialize_string_value_match(match):
    return _replacement_string_value[match.group(0)]
def serialize_string_value(value):
    return _re_string_value.sub(_serialize_string_value_match, value)


def serialize_url(value):
    return ''.join(
        r"\'" if c == "'" else
        r'\"' if c == '"' else
        r'\\' if c == '\\' else
        r'\ ' if c == ' ' else
        r'\9 ' if c == '\t' else
        r'\A ' if c == '\n' else
        r'\D ' if c == '\r' else
        r'\C ' if c == '\f' else
        r'\(' if c == '(' else
        r'\)' if c == ')' else
        c
        for c in value
    )


# https://drafts.csswg.org/css-syntax/#serialization-tables
def _serialize_to(nodes, write, tracker=None):
    """Serialize an iterable of nodes to CSS syntax.

    White chunks as a string by calling the provided :obj:`write` callback.

    When a :class:`_ProvenanceTracker` is given as ``tracker``, every chunk is
    also recorded there with its origin: the node that produced it, or one of
    the synthetic separators inserted below to preserve semantics. The plain
    ``write`` callback still receives every chunk so that :func:`serialize`
    keeps its exact previous behavior.

    """
    bad_pairs = BAD_PAIRS
    previous_type = None
    for node in nodes:
        serialization_type = (node.type if node.type != 'literal'
                              else node.value)
        if (previous_type, serialization_type) in bad_pairs:
            write('/**/')
            if tracker is not None:
                tracker.write_synthetic('/**/', 'bad-pair')
        elif previous_type == '\\' and not (
                serialization_type == 'whitespace' and
                node.value.startswith('\n')):
            write('\n')
            if tracker is not None:
                tracker.write_synthetic('\n', 'backslash-newline')
        node._serialize_to(write, tracker=tracker)
        if serialization_type == 'declaration':
            write(';')
            if tracker is not None:
                tracker.write_synthetic(';', 'declaration-semicolon')
        previous_type = serialization_type


BAD_PAIRS = set(
    [(a, b)
        for a in ('ident', 'at-keyword', 'hash', 'dimension', '#', '-', 'number')
        for b in ('ident', 'function', 'url', 'number', 'percentage',
                  'dimension', 'unicode-range')] +
    [(a, b)
        for a in ('ident', 'at-keyword', 'hash', 'dimension')
        for b in ('-', '-->')] +
    [(a, b)
        for a in ('#', '-', 'number', '@')
        for b in ('ident', 'function', 'url')] +
    [(a, b)
        for a in ('unicode-range', '.', '+')
        for b in ('number', 'percentage', 'dimension')] +
    [('@', b) for b in ('ident', 'function', 'url', 'unicode-range', '-')] +
    [('unicode-range', b) for b in ('ident', 'function', '?')] +
    [(a, '=') for a in '$*^~|'] +
    [('ident', '() block'), ('|', '|'), ('/', '*')]
)
