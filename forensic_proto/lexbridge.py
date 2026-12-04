"""Bridge to the real ``license_expression`` lexical parser, AST and renderer.

The extraction pipeline here mirrors ``Licensing.parse`` stage by stage:

1. ``Licensing.get_advanced_tokenizer().tokenize(text)`` -- the Aho-Corasick
   lexer (``license_expression._pyahocorasick.Trie``) producing
   :class:`Token` objects with inclusive zero-based ``start``/``end`` spans
   (``text[start:end + 1] == token.string``).
2. ``build_symbols_from_unknown_tokens`` -- merge contiguous unknown runs.
3. whitespace-only tokens are skipped exactly like ``Licensing.tokenize``.
4. ``build_token_groups_for_with_subexpression`` /
   ``is_with_subexpression`` -- the library's own WITH-triple grouping that
   creates ``LicenseWithExceptionSymbol`` pairing evidence.
5. ``Licensing.parse(text, strict=True)`` -- the expression structure and
   ``render('{symbol.key}')`` / ``render_as_readable()`` rendering entries.

No pairing is inferred from regular expressions over the expression text.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The prototype lives inside the license-expression checkout; make the local
# ``src`` layout importable even when the package is not pip-installed.
_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from license_expression import (  # noqa: E402
    LicenseSymbol,
    LicenseWithExceptionSymbol,
    build_symbols_from_unknown_tokens,
    build_token_groups_for_with_subexpression,
    is_with_subexpression,
    load_licensing_from_license_index,
)

SPAN_SLICE_CONVENTION = "inclusive zero-based offsets: text[start:end+1]"


@dataclass(frozen=True)
class Span:
    """Inclusive zero-based character range (the library Token convention)."""

    start: int
    end: int

    def slice_text(self, text: str) -> str:
        return text[self.start : self.end + 1]

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "length": self.end - self.start + 1,
            "convention": SPAN_SLICE_CONVENTION,
        }


@dataclass
class ComponentEvidence:
    """One lexical component of an occurrence (license / WITH / exception /
    bare symbol)."""

    role: str
    surface: str
    span: Span
    canonical_key: str | None = None
    is_exception: bool | None = None
    resolved_by: str | None = None
    token_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = {
            "role": self.role,
            "surface": self.surface,
            "span": self.span.to_dict(),
        }
        if self.canonical_key is not None:
            data["canonical_key"] = self.canonical_key
        if self.is_exception is not None:
            data["is_exception"] = self.is_exception
        if self.resolved_by is not None:
            data["resolved_by"] = self.resolved_by
        if self.token_kind is not None:
            data["token_kind"] = self.token_kind
        return data


@dataclass
class LexOccurrence:
    """A single occurrence found in one expression string: either a WITH
    pairing or a bare license/exception symbol."""

    kind: str  # "with_pair" or "bare_symbol"
    components: list[ComponentEvidence] = field(default_factory=list)
    pairing_key: str | None = None
    license_key: str | None = None
    exception_key: str | None = None
    ast_node_type: str | None = None
    ast_render: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "pairing_key": self.pairing_key,
            "license_key": self.license_key,
            "exception_key": self.exception_key,
            "ast_node_type": self.ast_node_type,
            "ast_render": self.ast_render,
            "components": [c.to_dict() for c in self.components],
        }


@dataclass
class ExpressionLex:
    """Full lexical + structural analysis of one expression text."""

    expression_text: str
    occurrences: list[LexOccurrence] = field(default_factory=list)
    strict_parse_ok: bool = False
    parse_error: str | None = None
    canonical_render: str | None = None
    readable_render: str | None = None
    ast_pairing_keys: list[str] = field(default_factory=list)
    ast_bare_keys: list[str] = field(default_factory=list)
    structure_consistent: bool = False
    basis: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "expression_text": self.expression_text,
            "strict_parse_ok": self.strict_parse_ok,
            "parse_error": self.parse_error,
            "canonical_render": self.canonical_render,
            "readable_render": self.readable_render,
            "ast_pairing_keys": self.ast_pairing_keys,
            "ast_bare_keys": self.ast_bare_keys,
            "structure_consistent": self.structure_consistent,
            "basis": self.basis,
            "occurrences": [o.to_dict() for o in self.occurrences],
        }


def build_local_licensing(catalog_path: str | Path):
    """Build a ``Licensing`` from a local license-index JSON mapping list.

    Uses the library's own ``load_licensing_from_license_index`` entry point,
    so alias normalization, keyword handling and strict WITH validation behave
    exactly like the ordinary symbol-list machinery.
    """
    catalog_path = Path(catalog_path)
    index = json.loads(catalog_path.read_text(encoding="utf-8"))
    return load_licensing_from_license_index(index)


def _normalized_surface(surface: str) -> str:
    return " ".join(surface.lower().split())


def _resolve_symbol(symbol: LicenseSymbol, surface: str) -> tuple[str, str]:
    """Return (canonical_key, resolved_by) for a lexer symbol token."""
    norm = _normalized_surface(surface)
    key_norm = symbol.key.lower()
    if norm == key_norm:
        if surface == symbol.key:
            return symbol.key, "known-symbol-key"
        return symbol.key, "known-symbol-key(case/space-insensitive)"
    aliases = {_normalized_surface(a): a for a in (symbol.aliases or ())}
    if norm in aliases:
        return symbol.key, f"alias:{aliases[norm]}"
    return symbol.key, "synthesized-unknown-symbol"


def _ast_structure(expression_text: str, licensing) -> dict[str, Any]:
    """Parse with the real parser and enumerate the AST leaves via
    ``get_literals()`` -- the same traversal used by
    ``Licensing.license_symbols``."""
    info: dict[str, Any] = {
        "strict_parse_ok": False,
        "parse_error": None,
        "canonical_render": None,
        "readable_render": None,
        "pairing_keys": [],
        "bare_keys": [],
        "leaf_nodes": [],
    }
    try:
        parsed = licensing.parse(expression_text, strict=True)
    except Exception as exc:  # noqa: BLE001 - recorded as forensic evidence
        info["parse_error"] = f"{type(exc).__name__}: {exc}"
        return info

    info["strict_parse_ok"] = True
    info["canonical_render"] = parsed.render("{symbol.key}")
    info["readable_render"] = parsed.render_as_readable()

    for leaf in parsed.get_literals():
        if isinstance(leaf, LicenseWithExceptionSymbol):
            pair_key = (
                f"{leaf.license_symbol.key} WITH {leaf.exception_symbol.key}"
            )
            info["pairing_keys"].append(pair_key)
            info["leaf_nodes"].append(
                {
                    "node_type": "LicenseWithExceptionSymbol",
                    "render": str(leaf),
                    "license_key": leaf.license_symbol.key,
                    "exception_key": leaf.exception_symbol.key,
                }
            )
        elif isinstance(leaf, LicenseSymbol):
            info["bare_keys"].append(leaf.key)
            info["leaf_nodes"].append(
                {
                    "node_type": "LicenseSymbol",
                    "render": str(leaf),
                    "license_key": leaf.key,
                    "is_exception": leaf.is_exception,
                }
            )
        else:
            info["leaf_nodes"].append(
                {"node_type": type(leaf).__name__, "render": str(leaf)}
            )
    return info


def analyze_expression(expression_text: str, licensing) -> ExpressionLex:
    """Run the actual license-expression lexer stages and AST on one text.

    Returns an :class:`ExpressionLex` with occurrence-level span evidence and
    a cross-check between the lexer's WITH grouping and the parsed AST.
    """
    result = ExpressionLex(expression_text=expression_text)

    # Stage 1-4: the real advanced lexer + the library's own WITH grouping.
    tokenizer = licensing.get_advanced_tokenizer()
    raw_tokens = list(tokenizer.tokenize(expression_text))
    symbol_tokens = list(build_symbols_from_unknown_tokens(raw_tokens))
    meaningful = [t for t in symbol_tokens if t.string and t.string.strip()]
    groups = list(build_token_groups_for_with_subexpression(meaningful))

    lex_pair_keys: list[str] = []
    lex_bare_keys: list[str] = []

    for group in groups:
        if len(group) == 3 and is_with_subexpression(group):
            lic_token, with_token, exc_token = group
            lic_sym: LicenseSymbol = lic_token.value
            exc_sym: LicenseSymbol = exc_token.value

            lic_key, lic_via = _resolve_symbol(lic_sym, lic_token.string)
            exc_key, exc_via = _resolve_symbol(exc_sym, exc_token.string)
            pair_key = f"{lic_key} WITH {exc_key}"
            lex_pair_keys.append(pair_key)

            components = [
                ComponentEvidence(
                    role="license",
                    surface=lic_token.string,
                    span=Span(lic_token.start, lic_token.end),
                    canonical_key=lic_key,
                    is_exception=bool(getattr(lic_sym, "is_exception", False)),
                    resolved_by=lic_via,
                    token_kind="TOKEN_SYMBOL",
                ),
                ComponentEvidence(
                    role="with_keyword",
                    surface=with_token.string,
                    span=Span(with_token.start, with_token.end),
                    token_kind="TOKEN_WITH",
                    resolved_by="keyword:with(case-insensitive)",
                ),
                ComponentEvidence(
                    role="exception",
                    surface=exc_token.string,
                    span=Span(exc_token.start, exc_token.end),
                    canonical_key=exc_key,
                    is_exception=bool(getattr(exc_sym, "is_exception", False)),
                    resolved_by=exc_via,
                    token_kind="TOKEN_SYMBOL",
                ),
            ]
            result.occurrences.append(
                LexOccurrence(
                    kind="with_pair",
                    components=components,
                    pairing_key=pair_key,
                    license_key=lic_key,
                    exception_key=exc_key,
                    ast_node_type="LicenseWithExceptionSymbol",
                    ast_render=pair_key,
                )
            )
            continue

        # Singleton group: a structural keyword/paren or a bare symbol.
        for token in group:
            value = token.value
            if isinstance(value, LicenseSymbol):
                key, via = _resolve_symbol(value, token.string)
                lex_bare_keys.append(key)
                result.occurrences.append(
                    LexOccurrence(
                        kind="bare_symbol",
                        components=[
                            ComponentEvidence(
                                role=(
                                    "exception"
                                    if getattr(value, "is_exception", False)
                                    else "license"
                                ),
                                surface=token.string,
                                span=Span(token.start, token.end),
                                canonical_key=key,
                                is_exception=bool(
                                    getattr(value, "is_exception", False)
                                ),
                                resolved_by=via,
                                token_kind="TOKEN_SYMBOL",
                            )
                        ],
                        pairing_key=key,
                        license_key=key,
                        exception_key=(key if getattr(value, "is_exception", False) else None),
                        ast_node_type="LicenseSymbol",
                        ast_render=key,
                    )
                )

    # Stage 5: real parse + render structure.
    ast = _ast_structure(expression_text, licensing)
    result.strict_parse_ok = ast["strict_parse_ok"]
    result.parse_error = ast["parse_error"]
    result.canonical_render = ast["canonical_render"]
    result.readable_render = ast["readable_render"]
    result.ast_pairing_keys = ast["pairing_keys"]
    result.ast_bare_keys = ast["bare_keys"]

    result.structure_consistent = (
        result.strict_parse_ok
        and lex_pair_keys == ast["pairing_keys"]
        and lex_bare_keys == ast["bare_keys"]
    )

    result.basis = [
        "词法：Licensing.get_advanced_tokenizer() 底层为 Aho-Corasick Trie，"
        "Token.start/end 为闭区间，text[start:end+1] 即原始表面文本",
        "分组：license_expression.build_token_groups_for_with_subexpression "
        "将连续的 (license, WITH, exception) 三个词法 Token 归为 WITH 配对",
        "结构：Licensing.parse(strict=True) 生成 "
        "LicenseWithExceptionSymbol(license_symbol, exception_symbol)，"
        "strict 模式校验右侧必须是 is_exception=True 的例外",
        "渲染：expression.render('{symbol.key}') 用规范键渲染，"
        "别名/大小写/空白/括号归一后配对键稳定",
        f"交叉核对：词法配对序列 {lex_pair_keys} / 裸符号序列 {lex_bare_keys} "
        f"与 AST get_literals() 序列一致={result.structure_consistent}",
    ]
    return result


def plain_symbol_list(expression_texts: list[str], licensing) -> list[dict[str, Any]]:
    """Follow the existing ordinary symbol-list behavior.

    This is a thin call over ``Licensing.license_symbols`` (the library's
    plain, decomposed, deduplicated symbol enumeration) -- no custom symbol
    extraction. Returns ordered canonical symbol dicts.
    """
    combined = " AND ".join(text for text in expression_texts if text.strip())
    if not combined:
        return []
    symbols = licensing.license_symbols(
        combined, unique=True, decompose=True
    )
    catalog = {s.key: s for s in licensing.known_symbols.values()}
    rows = []
    for symbol in symbols:
        known = catalog.get(symbol.key)
        rows.append(
            {
                "key": symbol.key,
                "is_exception": bool(getattr(symbol, "is_exception", False)),
                "aliases": list(getattr(symbol, "aliases", ()) or ()),
                "known_in_catalog": known is not None,
            }
        )
    return rows
