"""Allowlist sanitization for registered CSS custom properties.

The sanitizer parses CSS with :mod:`tinycss2` and keeps only declarations
whose *decoded* custom-property identity belongs to a registered allowlist.
Property names written with CSS escapes (for example ``--a\\63 cent``) are
matched by their decoded identity because
:attr:`tinycss2.ast.Declaration.name` is already unescaped.  Non-ASCII names
such as ``--颜色`` are matched as ordinary Unicode strings.

Two comment policies are supported through ``keep_comments``:

* ``True`` (the default) retains every comment that rides along with a kept
  declaration or stands inside a kept rule body.
* ``False`` removes comments.  A comment is often the only separator between
  two significant tokens of different kinds (as in ``42/* note */red``);
  deleting it raw would merge the tokens (``42red`` re-parses as a
  dimension).  The comment-stripping path therefore re-inserts whitespace at
  every boundary whose concatenated serialization would re-tokenize into a
  different signature.

The module also exposes :func:`token_signature`, a structural fingerprint
used by the generated regression to compare the intended tokens with the
tokens re-parsed from the cleaned CSS.
"""

from __future__ import annotations

from collections.abc import Iterable

from .ast import (
    AtRule,
    Comment,
    CurlyBracketsBlock,
    Declaration,
    FunctionBlock,
    ParenthesesBlock,
    ParseError,
    QualifiedRule,
    SquareBracketsBlock,
    WhitespaceToken,
)
from .parser import parse_blocks_contents, parse_stylesheet
from .serializer import serialize
from .tokenizer import parse_component_value_list

__all__ = [
    'CustomPropertySanitizer',
    'sanitize_custom_properties',
    'token_signature',
    'value_token_signatures',
]

_BLOCK_TYPES = (
    ParenthesesBlock,
    SquareBracketsBlock,
    CurlyBracketsBlock,
    FunctionBlock,
)


def token_signature(node):
    """Return a hashable identity/type fingerprint for a component value.

    The first element is the tinycss2 token ``type``.  Identity-bearing
    fields (decoded identifier/unit/name, numeric representation, string
    value, block contents) are included so that a token whose *identity*
    changed even while its broad type stayed the same is distinguishable.
    """
    node_type = node.type
    if node_type == 'ident':
        return ('ident', node.value)
    if node_type == 'number':
        return ('number', node.representation, node.is_integer)
    if node_type == 'dimension':
        return ('dimension', node.representation, node.unit)
    if node_type == 'percentage':
        return ('percentage', node.representation)
    if node_type == 'hash':
        return ('hash', node.value, node.is_identifier)
    if node_type == 'string':
        return ('string', node.value)
    if node_type == 'url':
        return ('url', node.value)
    if node_type == 'literal':
        return ('literal', node.value)
    if node_type == 'comment':
        return ('comment', node.value)
    if node_type == 'whitespace':
        return ('whitespace', node.value)
    if node_type == 'at-keyword':
        return ('at-keyword', node.value)
    if node_type == 'unicode-range':
        return ('unicode-range', node.start, node.end)
    if node_type == 'function':
        return (
            'function', node.name,
            tuple(token_signature(child) for child in node.arguments),
        )
    if node_type in ('() block', '[] block', '{} block'):
        return (
            node_type,
            tuple(token_signature(child) for child in node.content),
        )
    if isinstance(node, ParseError):
        return ('parse-error', node.kind, node.message)
    value = getattr(node, 'value', None)
    return (node_type, value if value is not None else repr(node))


def value_token_signatures(value_nodes):
    """Signatures of the significant (non-whitespace, non-comment) tokens."""
    return [
        token_signature(node)
        for node in value_nodes
        if node.type not in ('whitespace', 'comment')
    ]


def _boundary_changes_tokens(left, right):
    """Whether concatenating two node serializations re-tokenizes differently."""
    joined = left.serialize() + right.serialize()
    reparsed = parse_component_value_list(joined, skip_comments=True)
    joined_signatures = [
        token_signature(token)
        for token in reparsed
        if token.type != 'whitespace'
    ]
    pair_signatures = [token_signature(left), token_signature(right)]
    return joined_signatures != pair_signatures


def _separate_adjacent_significant(nodes):
    """Insert whitespace between adjacent tokens that would merge on re-parse."""
    separated = []
    previous = None
    for node in nodes:
        if isinstance(node, WhitespaceToken):
            separated.append(node)
            previous = None
            continue
        if previous is not None and _boundary_changes_tokens(previous, node):
            separated.append(WhitespaceToken(0, 0, ' '))
        separated.append(node)
        previous = node
    return separated


def _strip_comments(nodes):
    """Remove comment nodes recursively and keep token boundaries safe."""
    cleaned = []
    for node in nodes:
        if isinstance(node, Comment):
            continue
        if isinstance(node, FunctionBlock):
            node.arguments = _strip_comments(node.arguments)
        elif isinstance(node, _BLOCK_TYPES):
            node.content = _strip_comments(node.content)
        cleaned.append(node)
    return _separate_adjacent_significant(cleaned)


def _clean_block_content(nodes, allowed, keep_comments):
    """Filter a raw block token list into serializable AST nodes.

    Returns ``(cleaned_nodes, kept_declaration_count)`` where the count only
    covers declarations directly owned by this block.
    """
    parsed = parse_blocks_contents(
        nodes, skip_comments=False, skip_whitespace=False)
    cleaned = []
    kept_declarations = 0
    for item in parsed:
        if isinstance(item, Declaration):
            if item.name in allowed:
                if not keep_comments:
                    item.value = _strip_comments(item.value)
                cleaned.append(item)
                kept_declarations += 1
        elif isinstance(item, Comment):
            if keep_comments:
                cleaned.append(item)
        elif isinstance(item, WhitespaceToken):
            # Block-level layout trivia is regenerated by the serializer;
            # whitespace inside declaration values is preserved there.
            continue
        elif isinstance(item, QualifiedRule):
            nested = _clean_qualified_rule(item, allowed, keep_comments)
            if nested is not None:
                cleaned.append(nested)
        elif isinstance(item, AtRule):
            nested = _clean_at_rule(item, allowed, keep_comments)
            if nested is not None:
                cleaned.append(nested)
        elif isinstance(item, ParseError):
            continue
        else:
            cleaned.append(item)
    return cleaned, kept_declarations


def _has_surviving_structure(nodes):
    return any(
        isinstance(node, (Declaration, QualifiedRule, AtRule))
        for node in nodes
    )


def _clean_qualified_rule(rule, allowed, keep_comments):
    cleaned, kept_count = _clean_block_content(
        rule.content, allowed, keep_comments)
    if kept_count == 0 and not _has_surviving_structure(cleaned):
        return None
    rule.content = cleaned
    return rule


def _clean_at_rule(at_rule, allowed, keep_comments):
    if at_rule.content is None:
        return None
    cleaned, kept_count = _clean_block_content(
        at_rule.content, allowed, keep_comments)
    if kept_count == 0 and not _has_surviving_structure(cleaned):
        return None
    at_rule.content = cleaned
    return at_rule


class CustomPropertySanitizer:
    """Sanitize a stylesheet against a registered set of custom properties.

    Parameters
    ----------
    allowed_names:
        Iterable of decoded custom-property identities (for example
        ``{'--accent', '--颜色'}``).  Matching is exact and case-sensitive,
        matching CSS custom-property semantics; escape sequences in the
        source are decoded before comparison.
    keep_comments:
        When ``True`` (default), comments are preserved.  When ``False``,
        comments are removed with token-boundary-safe re-spacing.
    """

    def __init__(self, allowed_names: Iterable[str], *, keep_comments: bool = True):
        self.allowed_names = frozenset(allowed_names)
        self.keep_comments = keep_comments

    def sanitize(self, css: str) -> str:
        """Return the cleaned CSS for ``css``."""
        return sanitize_custom_properties(
            css, self.allowed_names, keep_comments=self.keep_comments)


def sanitize_custom_properties(
    css: str,
    allowed_names: Iterable[str],
    *,
    keep_comments: bool = True,
) -> str:
    """Keep only registered custom-property declarations in ``css``.

    See :class:`CustomPropertySanitizer` for the matching and comment
    policies.  The returned string is produced by tinycss2's serializer
    from the filtered syntax tree and is safe to parse again.
    """
    allowed = frozenset(allowed_names)
    stylesheet = parse_stylesheet(
        css, skip_comments=False, skip_whitespace=False)
    output_rules = []
    for node in stylesheet:
        if isinstance(node, QualifiedRule):
            cleaned_rule = _clean_qualified_rule(
                node, allowed, keep_comments)
            if cleaned_rule is not None:
                output_rules.append(cleaned_rule)
        elif isinstance(node, AtRule):
            cleaned_at_rule = _clean_at_rule(
                node, allowed, keep_comments)
            if cleaned_at_rule is not None:
                output_rules.append(cleaned_at_rule)
    return '\n'.join(serialize([rule]) for rule in output_rules)
