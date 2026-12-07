# -*- coding: utf-8 -*-
"""Fixed-seed generative regression for the registered custom-property cleaner.

The cleaner under test is :func:`tinycss2.custom_properties.sanitize_custom_properties`.
The generator below independently defines the registered decoded property
identities and the normal value sequences; it never imports the allowlist
from the sanitizer.  Every generated stylesheet is pushed through both
cleaning paths (comments retained and comments skipped), and the surviving
CSS is parsed again with tinycss2.  Equivalence is judged by:

* the ordered list of decoded property identities (``Declaration.name`` is
  already unescaped, so escaped spellings and non-ASCII names collapse to
  their registry identity);
* the structural signature of every value's significant tokens (type plus
  identity-bearing fields such as ``value``/``unit``/``representation``);
* declaration and rule order;
* comment handling per path.

A mismatch is reported with the smallest failing sample (greedy model
delta-debugging) and the first token whose type or identity changed.
The module also contains negative controls proving the checker catches a
naive comment-stripping rewriter (the ``42/*c*/red`` -> ``42red`` merge).

Run with::

    .venv/bin/python -m pytest -q -o addopts= tests/test_custom_property_regression.py
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field

import pytest

from tinycss2 import (
    parse_one_component_value,
    parse_one_declaration,
    parse_stylesheet,
)
from tinycss2.ast import Comment, Declaration, ParseError, QualifiedRule
from tinycss2.custom_properties import (
    sanitize_custom_properties,
    token_signature,
    value_token_signatures,
)
from tinycss2.parser import parse_blocks_contents

# ---------------------------------------------------------------------------
# Fixed seed and scale cap (the generated set is deterministic and bounded).
# ---------------------------------------------------------------------------

SEED = 58635
RANDOM_CASE_COUNT = 40
MAX_RULES_PER_CASE = 3
MAX_DECLS_PER_RULE = 6
MAX_ATOMS_PER_VALUE = 6
MAX_CSS_CHARS = 4000

KIND_IDENT = 'ident'
KIND_NUMBER = 'number'
KIND_DIMENSION = 'dimension'

# ---------------------------------------------------------------------------
# Generator-owned registry: decoded custom-property identities.
# The sanitizer receives this set; the generator does not derive it from the
# implementation.  Custom-property identity is case-sensitive and Unicode.
# ---------------------------------------------------------------------------

ALLOWED_PROPERTIES = [
    '--accent',
    '--gap-size',
    '--brand-color',
    '--radius',
    '--layer-order',
    '--颜色',
    '--font-尺寸',
    '--token-mix',
]
ALLOWED_SET = frozenset(ALLOWED_PROPERTIES)

# Legal source spellings that decode to the same registered identity.
# Hex escapes use a trailing whitespace terminator where needed; the
# ``test_name_spelling_decodes_to_registered_identity`` test verifies all.
NAME_SPELLINGS = {
    '--accent': [
        '--accent',
        r'--a\63 cent',
        r'--a\000063cent',
        r'--\61 ccent',
    ],
    '--gap-size': [
        '--gap-size',
        r'--g\61 p-size',
        r'--gap\2d size',
        r'--gap-\73ize',
    ],
    '--brand-color': [
        '--brand-color',
        r'--brand-\63 olor',
        r'--br\61 nd-color',
    ],
    '--radius': [
        '--radius',
        r'--r\61 dius',
        r'--rad\69 us',
    ],
    '--layer-order': [
        '--layer-order',
        r'--layer-\6f rder',
        r'--l\61 yer-order',
    ],
    '--颜色': [
        '--颜色',
        r'--\989c\8272',
        r'--\989c色',
    ],
    '--font-尺寸': [
        '--font-尺寸',
        r'--font-\5c3a\5bf8',
        r'--font-\5c3a寸',
    ],
    '--token-mix': [
        '--token-mix',
        r'--token-\6d ix',
    ],
}

# Normal value sequences, defined independently of the sanitizer.
IDENT_ATOMS = [
    'red', 'blue', 'green', 'solid', 'dashed', 'block', 'flex', 'grid',
    'auto', 'none', 'wide', 'narrow', '主色', '圆角', '间距',
]
NUMBER_ATOMS = ['0', '1', '2', '7', '12', '100', '0.5', '3.14', '-1', '2.5']
DIMENSION_ATOMS = [
    '1px', '2px', '12px', '1.5rem', '10em', '42vw', '0.25s', '8pt', '3fr',
]
ATOM_POOLS = {
    KIND_IDENT: IDENT_ATOMS,
    KIND_NUMBER: NUMBER_ATOMS,
    KIND_DIMENSION: DIMENSION_ATOMS,
}

# Pairs of adjacent significant tokens of different kinds separated in the
# source only by a comment.  Raw comment deletion concatenates them into a
# single token of a different type/identity (for example '42' + 'red' ->
# the dimension token '42red').
MIXED_PAIRS = [
    ('42', 'red'),      # number + ident: '42red' re-parses as one dimension
    ('red', '42px'),    # ident + dimension: 'red42px' re-parses as one ident
    ('7', 'blue'),      # number + ident
    ('alpha', '10px'),  # ident + dimension
    ('1', '2px'),       # number + dimension: '12px' re-parses as one dimension
]
MIXED_COMMENT_WORDS = ['adj', 'guard', 'boundary', 'keep-tokens', 'edge']
COMMENT_WORDS = ['note', 'flag', 'layout', 'theme', 'z', 'clip']

UNREGISTERED_CUSTOM_PROPS = [
    '--evil', '--not-registered', '--tracking-id', '--注入变量',
]
ESCAPED_UNREGISTERED = [r'--ev\69 l', r'--tr\61 cking-id']
ORDINARY_PROPERTIES = [
    'color', 'margin', 'padding', 'display', 'font-size', 'background',
    'width',
]
SELECTORS = [
    '.box', '#app', '.card', 'html', 'body', '.a.b',
    '[data-theme="dark"]', '.卡片', 'main > section',
]


def atom_signature(text):
    """Canonical signature of an atom as parsed by tinycss2 itself."""
    node = parse_one_component_value(text)
    if isinstance(node, ParseError):
        raise AssertionError(
            f'generator produced invalid atom {text!r}: {node.message}')
    return token_signature(node)


def atom_kind(text):
    node = parse_one_component_value(text)
    if isinstance(node, ParseError):
        raise AssertionError(f'generator produced invalid atom {text!r}')
    return node.type


# ---------------------------------------------------------------------------
# Generator model and CSS rendering.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Atom:
    text: str
    kind: str
    signature: tuple


@dataclass
class ValuePlan:
    source: str
    atoms: list[Atom]
    comment_words: list[str] = field(default_factory=list)
    strict_gap: int | None = None

    @property
    def signatures(self):
        return [atom.signature for atom in self.atoms]


@dataclass
class DeclPlan:
    identity: str
    spelling: str
    value: ValuePlan
    important: bool = False
    leading_comments: list[str] = field(default_factory=list)

    @property
    def inner_comments(self):
        return list(self.value.comment_words)


@dataclass
class RulePlan:
    selector: str
    decls: list[DeclPlan]
    decoys: list[str] = field(default_factory=list)


@dataclass
class Case:
    case_id: str
    rules: list[RulePlan]
    css: str

    @property
    def expected_groups(self):
        return [[decl.identity for decl in rule.decls] for rule in self.rules]

    @property
    def expected_decls(self):
        records = []
        for rule in self.rules:
            for decl in rule.decls:
                records.append(ExpectedDecl(
                    identity=decl.identity,
                    important=decl.important,
                    signatures=decl.value.signatures,
                    inner_comments=list(decl.inner_comments),
                ))
        return records

    @property
    def expected_comments_keep(self):
        words = []
        for rule in self.rules:
            for decl in rule.decls:
                words.extend(decl.leading_comments)
                words.extend(decl.inner_comments)
        return words

    def has_comments(self):
        return bool(self.expected_comments_keep)


@dataclass(frozen=True)
class ExpectedDecl:
    identity: str
    important: bool
    signatures: list[tuple]
    inner_comments: list[str]


def make_atom(rng, kind=None):
    kind = kind or rng.choice(list(ATOM_POOLS))
    text = rng.choice(ATOM_POOLS[kind])
    return Atom(text=text, kind=atom_kind(text), signature=atom_signature(text))


def make_normal_value(rng):
    count = rng.randint(1, MAX_ATOMS_PER_VALUE)
    atoms = [make_atom(rng) for _ in range(count)]
    parts = [atoms[0].text]
    comment_words = []
    for index in range(count - 1):
        if rng.random() < 0.35:
            word = rng.choice(COMMENT_WORDS)
            comment_words.append(word)
            parts.append(f' /* {word} */ ')
        else:
            parts.append(' ')
        parts.append(atoms[index + 1].text)
    return ValuePlan(
        source=''.join(parts), atoms=atoms, comment_words=comment_words)


def make_mixed_value(pair=None, comment_word='adj'):
    left_text, right_text = pair or MIXED_PAIRS[0]
    left = Atom(left_text, atom_kind(left_text), atom_signature(left_text))
    right = Atom(right_text, atom_kind(right_text), atom_signature(right_text))
    source = f'{left_text}/* {comment_word} */{right_text}'
    return ValuePlan(
        source=source, atoms=[left, right],
        comment_words=[comment_word], strict_gap=0)


def render_case(case_id, rules):
    blocks = []
    for rule in rules:
        lines = [f'{rule.selector} {{']
        for decl in rule.decls:
            for word in decl.leading_comments:
                lines.append(f'  /* {word} */')
            bang = ' !important' if decl.important else ''
            lines.append(
                f'  {decl.spelling}: {decl.value.source}{bang};')
        for decoy in rule.decoys:
            lines.append(f'  {decoy};')
        lines.append('}')
        blocks.append('\n'.join(lines))
    return '\n\n'.join(blocks)


def make_case(case_id, rules):
    return Case(case_id=case_id, rules=rules, css=render_case(case_id, rules))


def _decoy_source(rng):
    choice = rng.randrange(3)
    if choice == 0:
        return f'{rng.choice(UNREGISTERED_CUSTOM_PROPS)}: {rng.choice(IDENT_ATOMS)}'
    if choice == 1:
        return f'{rng.choice(ESCAPED_UNREGISTERED)}: {rng.choice(NUMBER_ATOMS)}'
    return f'{rng.choice(ORDINARY_PROPERTIES)}: {rng.choice(DIMENSION_ATOMS)}'


def build_spelling_anchor():
    rules = []
    for identity, spellings in NAME_SPELLINGS.items():
        decls = []
        for index, spelling in enumerate(spellings):
            value = ValuePlan(
                source=['red', '12px', '3.14', 'auto'][index % 4],
                atoms=[Atom(
                    ['red', '12px', '3.14', 'auto'][index % 4],
                    atom_kind(['red', '12px', '3.14', 'auto'][index % 4]),
                    atom_signature(['red', '12px', '3.14', 'auto'][index % 4]),
                )],
            )
            decls.append(DeclPlan(identity=identity, spelling=spelling, value=value))
        rules.append(RulePlan(selector='.spellings', decls=decls))
    return make_case('anchor-name-spellings', rules)


def build_comment_slots_anchor():
    first = DeclPlan(
        identity='--accent', spelling='--accent',
        value=ValuePlan(
            source='red /* note */ 12px',
            atoms=[Atom('red', KIND_IDENT, atom_signature('red')),
                   Atom('12px', KIND_DIMENSION, atom_signature('12px'))],
            comment_words=['note']),
        leading_comments=['lead-a'],
    )
    second = DeclPlan(
        identity='--颜色', spelling=r'--\989c\8272',
        value=ValuePlan(
            source='主色 /* theme */ 0.5rem',
            atoms=[Atom('主色', KIND_IDENT, atom_signature('主色')),
                   Atom('0.5rem', KIND_DIMENSION, atom_signature('0.5rem'))],
            comment_words=['theme']),
        leading_comments=['lead-zh'],
    )
    rule = RulePlan(selector='.comment-slots', decls=[first, second],
                    decoys=['color: navy'])
    return make_case('anchor-comment-slots', [rule])


def build_no_comments_anchor():
    gap_value = ValuePlan(
        source='red 12px',
        atoms=[Atom('red', KIND_IDENT, atom_signature('red')),
               Atom('12px', KIND_DIMENSION, atom_signature('12px'))],
    )
    radius_value = ValuePlan(
        source='8pt',
        atoms=[Atom('8pt', KIND_DIMENSION, atom_signature('8pt'))],
    )
    decls = [
        DeclPlan('--gap-size', '--gap-size', gap_value),
        DeclPlan('--radius', r'--r\61 dius', radius_value),
    ]
    return make_case('anchor-no-comments', [
        RulePlan(selector='.plain', decls=decls,
                 decoys=['--evil: x', 'margin: 0'])])


def build_adjacency_anchor():
    mixed = DeclPlan(
        identity='--token-mix', spelling='--token-mix',
        value=make_mixed_value(('42', 'red'), 'adj'),
        leading_comments=['boundary-lead'],
    )
    normal = DeclPlan(
        identity='--brand-color', spelling=r'--brand-\63 olor',
        value=ValuePlan(source='blue 1.5rem', atoms=[
            Atom('blue', KIND_IDENT, atom_signature('blue')),
            Atom('1.5rem', KIND_DIMENSION, atom_signature('1.5rem')),
        ]),
    )
    rule = RulePlan(
        selector='.mixed', decls=[mixed, normal],
        decoys=[r'--ev\69 l: 1'])
    return make_case('anchor-adjacency', [rule])


def build_random_case(rng, index):
    case_id = f'gen-{index:03d}'
    rule_count = rng.randint(1, MAX_RULES_PER_CASE)
    rules = []
    for _ in range(rule_count):
        selector = rng.choice(SELECTORS)
        decl_count = rng.randint(1, MAX_DECLS_PER_RULE)
        identities = rng.sample(ALLOWED_PROPERTIES, decl_count)
        decls = []
        for identity in identities:
            spelling = rng.choice(NAME_SPELLINGS[identity])
            important = rng.random() < 0.12
            if rng.random() < 0.25:
                leading = [rng.choice([*COMMENT_WORDS, 'lead'])]
            else:
                leading = []
            if identity == '--token-mix' and rng.random() < 0.6:
                value = make_mixed_value(
                    pair=rng.choice(MIXED_PAIRS),
                    comment_word=rng.choice(MIXED_COMMENT_WORDS))
            else:
                value = make_normal_value(rng)
            decls.append(DeclPlan(
                identity=identity, spelling=spelling, value=value,
                important=important, leading_comments=leading))
        decoys = [_decoy_source(rng) for _ in range(rng.randint(0, 2))]
        rules.append(RulePlan(selector=selector, decls=decls, decoys=decoys))
    return make_case(case_id, rules)


def generate_cases(seed=SEED):
    rng = random.Random(seed)
    cases = [
        build_spelling_anchor(),
        build_comment_slots_anchor(),
        build_no_comments_anchor(),
        build_adjacency_anchor(),
    ]
    cases.extend(build_random_case(rng, index)
                 for index in range(RANDOM_CASE_COUNT))
    return cases


CASES = generate_cases(SEED)
CASE_BY_ID = {case.case_id: case for case in CASES}

# ---------------------------------------------------------------------------
# Parser-backed oracle: re-parse the cleaned CSS and extract the evidence.
# ---------------------------------------------------------------------------

@dataclass
class TokenDivergence:
    position: int
    expected: tuple | None
    actual: tuple | None
    change: str  # 'type' | 'identity' | 'count'


@dataclass
class Mismatch:
    case_id: str
    path: str
    phase: str
    detail: str
    first_token: TokenDivergence | None
    expected_names: list[str]
    actual_names: list[str]
    cleaned_css: str


class RegressionAssertionError(AssertionError):
    """Raised when a generated case does not survive cleaning unchanged."""

    def __init__(self, message, *, minimal_css='', first_token=None):
        super().__init__(message)
        self.minimal_css = minimal_css
        self.first_token = first_token


def extract_cleaned(css):
    """Return ``(rule_groups, comments, parse_errors)`` from re-parsed CSS."""
    stylesheet = parse_stylesheet(css, skip_comments=False)
    groups = []
    comments = []
    errors = []
    for rule in stylesheet:
        if isinstance(rule, ParseError):
            errors.append(rule)
        elif isinstance(rule, Comment):
            comments.append(rule)
        elif isinstance(rule, QualifiedRule):
            group = []
            for item in parse_blocks_contents(rule.content, skip_comments=False):
                if isinstance(item, Declaration):
                    group.append(item)
                    for value_node in item.value:
                        if isinstance(value_node, Comment):
                            comments.append(value_node)
                        elif isinstance(value_node, ParseError):
                            errors.append(value_node)
                elif isinstance(item, Comment):
                    comments.append(item)
                elif isinstance(item, ParseError):
                    errors.append(item)
            groups.append(group)
    return groups, comments, errors


def first_signature_divergence(expected, actual):
    for position in range(max(len(expected), len(actual))):
        expected_sig = expected[position] if position < len(expected) else None
        actual_sig = actual[position] if position < len(actual) else None
        if expected_sig == actual_sig:
            continue
        if expected_sig is None or actual_sig is None:
            change = 'count'
        elif expected_sig[0] != actual_sig[0]:
            change = 'type'
        else:
            change = 'identity'
        return TokenDivergence(position, expected_sig, actual_sig, change)
    return None


def verify_case(case, keep_comments, sanitize=sanitize_custom_properties):
    """Compare one generated case against the cleaned CSS.

    Returns a :class:`Mismatch` or ``None`` when the declaration identities,
    value token structures, order and comment policy all match.
    """
    path = 'keep-comments' if keep_comments else 'skip-comments'
    expected_names = case.expected_groups and [
        name for group in case.expected_groups for name in group]
    try:
        cleaned = sanitize(
            case.css, ALLOWED_SET, keep_comments=keep_comments)
    except Exception as exc:  # the cleaner itself must never crash
        return Mismatch(
            case.case_id, path, 'sanitizer-raised',
            f'{type(exc).__name__}: {exc}', None,
            expected_names, [], '')

    groups, comments, errors = extract_cleaned(cleaned)
    if errors:
        first_error = errors[0]
        return Mismatch(
            case.case_id, path, 'parse-error',
            f're-parsing cleaned CSS produced {len(errors)} error(s); '
            f'first: {first_error.kind}: {first_error.message}',
            None, expected_names,
            [decl.name for group in groups for decl in group], cleaned)

    actual_groups = [[decl.name for decl in group] for group in groups]
    if actual_groups != case.expected_groups:
        actual_flat = [decl for group in groups for decl in group]
        divergence = None
        for position, expected_decl in enumerate(case.expected_decls):
            actual_name = (actual_flat[position].name
                           if position < len(actual_flat) else None)
            if actual_name != expected_decl.identity:
                divergence = TokenDivergence(
                    position, ('declaration-name', expected_decl.identity),
                    ('declaration-name', actual_name),
                    'identity' if actual_name is not None else 'count')
                break
        if divergence is None and len(actual_flat) != len(case.expected_decls):
            divergence = TokenDivergence(
                len(case.expected_decls),
                ('declaration-count', len(case.expected_decls)),
                ('declaration-count', len(actual_flat)), 'count')
        return Mismatch(
            case.case_id, path, 'property-list',
            'decoded property list / rule grouping or order differs',
            divergence, expected_names,
            [name for group in actual_groups for name in group], cleaned)

    actual_flat = [decl for group in groups for decl in group]
    for position, (expected_decl, actual_decl) in enumerate(
            zip(case.expected_decls, actual_flat)):
        if actual_decl.important != expected_decl.important:
            return Mismatch(
                case.case_id, path, 'important-flag',
                f'declaration #{position} {expected_decl.identity!r}: '
                f'expected important={expected_decl.important}, '
                f'got {actual_decl.important}',
                TokenDivergence(position, ('important', expected_decl.important),
                                ('important', actual_decl.important), 'identity'),
                expected_names,
                [decl.name for decl in actual_flat], cleaned)
        divergence = first_signature_divergence(
            expected_decl.signatures,
            value_token_signatures(actual_decl.value))
        if divergence is not None:
            return Mismatch(
                case.case_id, path, 'value-token',
                f'declaration #{position} {expected_decl.identity!r} '
                f'value token structure differs',
                divergence, expected_names,
                [decl.name for decl in actual_flat], cleaned)

    actual_comment_words = [comment.value.strip() for comment in comments]
    if keep_comments:
        if actual_comment_words != case.expected_comments_keep:
            return Mismatch(
                case.case_id, path, 'comments',
                f'comment sequence mismatch: expected '
                f'{case.expected_comments_keep!r}, got {actual_comment_words!r}',
                None, expected_names,
                [decl.name for decl in actual_flat], cleaned)
    elif comments:
        return Mismatch(
            case.case_id, path, 'comments',
            f'skip-comments path retained {len(comments)} comment node(s): '
            f'{[comment.value.strip() for comment in comments][:5]!r}',
            None, expected_names,
            [decl.name for decl in actual_flat], cleaned)
    return None


# ---------------------------------------------------------------------------
# Minimal-sample reduction and human-readable failure output.
# ---------------------------------------------------------------------------

def _candidate_cases(case):
    """Yield smaller model-level cases that still describe the same check."""
    if len(case.rules) > 1:
        for removed in range(len(case.rules)):
            rules = [rule for index, rule in enumerate(case.rules)
                     if index != removed]
            yield make_case(f'{case.case_id}-minus-rule', rules)
    for rule_index, rule in enumerate(case.rules):
        if rule.decoys:
            reduced_rules = [
                RulePlan(selector=item.selector, decls=list(item.decls),
                         decoys=[] if index == rule_index else list(item.decoys))
                for index, item in enumerate(case.rules)]
            yield make_case(f'{case.case_id}-minus-decoys', reduced_rules)
        if len(rule.decls) > 1:
            for removed_decl in range(len(rule.decls)):
                reduced_rules = []
                for index, item in enumerate(case.rules):
                    if index == rule_index:
                        decls = [decl for decl_index, decl in enumerate(item.decls)
                                 if decl_index != removed_decl]
                        reduced_rules.append(RulePlan(
                            selector=item.selector, decls=decls,
                            decoys=list(item.decoys)))
                    else:
                        reduced_rules.append(item)
                yield make_case(f'{case.case_id}-minus-decl', reduced_rules)


def minimize_case(case, keep_comments, sanitize):
    """Greedy delta-debugging over the generator model."""
    current = case
    mismatch = verify_case(current, keep_comments, sanitize)
    if mismatch is None:
        return case, None
    while True:
        for candidate in _candidate_cases(current):
            candidate_mismatch = verify_case(
                candidate, keep_comments, sanitize)
            if candidate_mismatch is not None:
                current = candidate
                mismatch = candidate_mismatch
                break
        else:
            return current, mismatch


_CHANGE_LABELS = {
    'type': '值类型改变 (type changed)',
    'identity': '身份改变 (identity changed)',
    'count': '记号数量改变 (token count changed)',
}


def format_failure(case, mismatch, minimal, minimal_mismatch, keep_comments):
    report = minimal_mismatch or mismatch
    path_label = '保留注释 keep-comments' if keep_comments else '跳过注释 skip-comments'
    lines = [
        'CSS 自定义属性清洗回归失败 / custom-property sanitizer regression',
        f'  seed={SEED} case={case.case_id} path={path_label}',
        f'  阶段 phase={report.phase}: {report.detail}',
        '',
        '最小样例 (minimal failing sample):',
        '```css',
        minimal.css.strip(),
        '```',
        '',
        '清洗后 CSS (sanitized output):',
        '```css',
        report.cleaned_css.strip(),
        '```',
        '',
        f'期望属性清单 expected properties: {report.expected_names!r}',
        f'实际属性清单 actual properties:   {report.actual_names!r}',
    ]
    if report.first_token is not None:
        token = report.first_token
        change_label = _CHANGE_LABELS.get(token.change, token.change)
        lines += [
            '',
            '第一个改变身份或值类型的记号 (first changed token):',
            f'  position={token.position}  {change_label}',
            f'  expected signature: {token.expected!r}',
            f'  actual   signature: {token.actual!r}',
        ]
    lines.append('')
    lines.append(
        'Re-run this single generated sample with: '
        f'pytest tests/test_custom_property_regression.py -k {case.case_id}')
    return '\n'.join(lines)


def assert_regression(case, *, keep_comments, sanitize=sanitize_custom_properties):
    mismatch = verify_case(case, keep_comments, sanitize)
    if mismatch is None:
        return
    minimal, minimal_mismatch = minimize_case(case, keep_comments, sanitize)
    message = format_failure(
        case, mismatch, minimal, minimal_mismatch, keep_comments)
    report = minimal_mismatch or mismatch
    raise RegressionAssertionError(
        message, minimal_css=minimal.css,
        first_token=report.first_token)


# ---------------------------------------------------------------------------
# Deliberately unsafe sanitizer used by the negative-control tests.
# It decodes property names correctly but rebuilds values by raw string
# concatenation after deleting comment nodes, with no boundary guard.
# ---------------------------------------------------------------------------

def naive_comment_stripping_sanitizer(css, allowed_names, *, keep_comments):
    allowed = frozenset(allowed_names)
    stylesheet = parse_stylesheet(css, skip_comments=False)
    output_rules = []
    for rule in stylesheet:
        if not isinstance(rule, QualifiedRule):
            continue
        kept = []
        for item in parse_blocks_contents(rule.content, skip_comments=False):
            if not isinstance(item, Declaration) or item.name not in allowed:
                continue
            if keep_comments:
                value_text = ''.join(token.serialize() for token in item.value)
            else:
                value_text = ''.join(
                    token.serialize() for token in item.value
                    if token.type != 'comment')
            bang = '!important' if item.important else ''
            kept.append(f'{item.name}: {value_text}{bang};')
        if kept:
            selector = ''.join(token.serialize() for token in rule.prelude)
            output_rules.append(f'{selector}{{{"".join(kept)}}}')
    return '\n'.join(output_rules)


def raw_literal_name_sanitizer(css, allowed_names, *, keep_comments):
    """Buggy cleaner that allowlists the raw name text without decoding CSS
    escapes.  Escaped spellings of a registered identity are therefore not
    recognised (and a terminating escape space can split the name)."""
    allowed = set(allowed_names)
    output_rules = []
    for match in re.finditer(r'([^{}]+)\{([^{}]*)\}', css):
        selector, body = match.group(1), match.group(2)
        kept = []
        for chunk in body.split(';'):
            if ':' not in chunk:
                continue
            name_part, value_part = chunk.split(':', 1)
            raw_tokens = name_part.split()
            raw_name = raw_tokens[-1] if raw_tokens else ''
            if raw_name in allowed:
                kept.append(f'{raw_name}:{value_part.strip()};')
        if kept:
            output_rules.append(f'{selector.strip()}{{{"".join(kept)}}}')
    return '\n'.join(output_rules)


# ---------------------------------------------------------------------------
# The generated regression: one pytest item per seeded case and comment path.
# ---------------------------------------------------------------------------

SPELLING_PAIRS = [
    (identity, spelling)
    for identity, spellings in NAME_SPELLINGS.items()
    for spelling in spellings
]


@pytest.mark.parametrize('case', CASES, ids=[case.case_id for case in CASES])
def test_keep_comments_path_preserves_identity_and_token_structure(case):
    assert_regression(case, keep_comments=True)


@pytest.mark.parametrize('case', CASES, ids=[case.case_id for case in CASES])
def test_skip_comments_path_preserves_identity_and_token_structure(case):
    assert_regression(case, keep_comments=False)


# ---------------------------------------------------------------------------
# Generator-contract and diagnostic tests.
# ---------------------------------------------------------------------------

def test_fixed_seed_reproduces_the_same_corpus():
    regenerated = generate_cases(SEED)
    assert [case.case_id for case in regenerated] == [case.case_id for case in CASES]
    assert [case.css for case in regenerated] == [case.css for case in CASES]


@pytest.mark.parametrize(
    'identity,spelling', SPELLING_PAIRS,
    ids=[f'{identity}-spelling-{index}'
         for index, (identity, _spelling) in enumerate(SPELLING_PAIRS)],
)
def test_name_spelling_decodes_to_registered_identity(identity, spelling):
    declaration = parse_one_declaration(f'{spelling}: red')
    assert declaration.type == 'declaration', declaration
    assert declaration.name == identity
    assert identity in ALLOWED_SET


def test_corpus_covers_escaped_same_name_non_ascii_and_optional_comments():
    case_ids = {case.case_id for case in CASES}
    assert 'anchor-name-spellings' in case_ids
    assert 'anchor-comment-slots' in case_ids
    assert 'anchor-no-comments' in case_ids
    assert 'anchor-adjacency' in case_ids

    corpus_css = '\n'.join(case.css for case in CASES)
    assert r'\63' in corpus_css or r'\61' in corpus_css
    assert r'\989c' in corpus_css
    assert '--颜色' in corpus_css
    assert '--font-尺寸' in corpus_css

    assert any(case.has_comments() for case in CASES)
    assert any(not case.has_comments() for case in CASES)

    mixed_declarations = [
        (case.case_id, decl)
        for case in CASES
        for rule in case.rules
        for decl in rule.decls
        if decl.value.strict_gap is not None
    ]
    assert mixed_declarations, 'generator must include adjacent mixed-kind tokens'
    for case_id, decl in mixed_declarations:
        kinds = [atom.kind for atom in decl.value.atoms]
        assert len(kinds) >= 2
        assert len(set(kinds)) == len(kinds), (case_id, decl.identity, kinds)
        assert decl.value.comment_words, 'mixed adjacency is comment-separated'

    assert len(CASES) <= RANDOM_CASE_COUNT + 4
    for case in CASES:
        assert len(case.css) <= MAX_CSS_CHARS
        for rule in case.rules:
            assert len(rule.decls) <= MAX_DECLS_PER_RULE


def test_adjacency_anchor_two_comment_paths_have_expected_shapes():
    case = CASE_BY_ID['anchor-adjacency']
    kept = sanitize_custom_properties(case.css, ALLOWED_SET, keep_comments=True)
    skipped = sanitize_custom_properties(case.css, ALLOWED_SET, keep_comments=False)

    assert '/* adj */' in kept
    assert '--token-mix: 42/* adj */red' in kept
    assert '/*' not in skipped and '*/' not in skipped
    assert '--token-mix: 42 red' in skipped

    keep_mismatch = verify_case(case, keep_comments=True)
    skip_mismatch = verify_case(case, keep_comments=False)
    assert keep_mismatch is None
    assert skip_mismatch is None


def test_negative_control_naive_comment_strip_is_caught_with_minimal_sample():
    case = CASE_BY_ID['anchor-adjacency']
    mismatch = verify_case(
        case, keep_comments=False,
        sanitize=naive_comment_stripping_sanitizer)
    assert mismatch is not None
    assert mismatch.phase == 'value-token'
    assert mismatch.first_token is not None
    assert mismatch.first_token.position == 0
    assert mismatch.first_token.change == 'type'
    assert mismatch.first_token.expected[0] == KIND_NUMBER
    assert mismatch.first_token.actual[0] == KIND_DIMENSION

    with pytest.raises(RegressionAssertionError) as exc_info:
        assert_regression(
            case, keep_comments=False,
            sanitize=naive_comment_stripping_sanitizer)
    message = str(exc_info.value)
    assert '最小样例' in message
    assert '第一个改变身份或值类型的记号' in message
    assert 'number' in message and 'dimension' in message
    assert '42' in message and 'red' in message
    assert exc_info.value.first_token is not None
    assert exc_info.value.first_token.change == 'type'
    assert exc_info.value.minimal_css.strip().startswith('.mixed')
    assert '--token-mix: 42/* adj */red;' in exc_info.value.minimal_css


def test_diagnostics_report_declaration_identity_drift():
    case = CASE_BY_ID['anchor-name-spellings']
    mismatch = verify_case(
        case, keep_comments=True, sanitize=raw_literal_name_sanitizer)
    assert mismatch is not None
    assert mismatch.phase == 'property-list'
    assert mismatch.first_token is not None
    assert mismatch.first_token.change in ('identity', 'count')

    with pytest.raises(RegressionAssertionError) as exc_info:
        assert_regression(
            case, keep_comments=True,
            sanitize=raw_literal_name_sanitizer)
    message = str(exc_info.value)
    assert '最小样例' in message
    assert '属性清单' in message
    assert exc_info.value.first_token is not None
    assert exc_info.value.first_token.change in ('identity', 'count')
    minimal_css = exc_info.value.minimal_css
    assert '\\6d' in minimal_css or '\\989c' in minimal_css


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(pytest.main([__file__, '-v', '-o', 'addopts=']))
