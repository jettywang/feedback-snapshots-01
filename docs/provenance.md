# Reference Provenance and Lookback

When an editing console cuts several annotations out of one Markdown document
and a publishing page recombines the cuts in business order, a link rendered on
the page must still be traceable to:

1. the exact citation **occurrence** in the original document (independent
   source position and stable id);
2. the link's **actual target** (the normalized `href` the parser used);
3. the **definition source** that was effective at parse time (label, target
   and source position).

Two reference links with identical visible text may bind to different
definitions (for example `[项目手册][handbook-a]` and
`[项目手册][handbook-b]`), and the definition that resolved a citation may
live outside every cut region.  The optional provenance recorder in
[`markdown_it.provenance`](api/markdown_it) records this lineage without
changing normal parsing or rendering: ordinary `MarkdownIt.parse` calls are
unaffected and no provenance data is written unless you use
[`ReferenceProvenance`](#recording-a-parse).

The end-to-end scenario from the task is executable as
`scripts/verify_reference_provenance.py` and covered by
`tests/test_api/test_reference_provenance.py`.

## Recording a parse

```python
from markdown_it import MarkdownIt
from markdown_it.provenance import ReferenceProvenance

md = MarkdownIt("commonmark")
tool = ReferenceProvenance(md)
tokens, ledger = tool.record(source_markdown)

for occurrence in ledger.occurrences:
    print(
        occurrence.id,
        occurrence.status.value,
        occurrence.position.line,
        occurrence.text,
        occurrence.href,
        occurrence.definition(ledger),
    )
```

`ledger` contains:

- `occurrences`: one immutable `Occurrence` per citation in original source
  order, each with a stable `occ-0001`-style id, absolute offsets plus
  1-based line/column `Position`, the exact source `raw` syntax, the actual
  `href`, the reference label/form and a `definition_id`;
- `definitions`: every collected `DefinitionSource`, including the effective
  definition (first definition wins, matching markdown-it) and losing
  duplicates recorded with `effective=False` and their own source maps.

The recorder installs a private event sink in the parse `env`; the two core
rules (`rules_block/reference.py` and `rules_inline/link.py`) only append
events when that sink is present.  Provenance ids are also stamped onto the
matching `link_open` tokens as `token.meta["prov_id"]`, so they survive
`Token.as_dict` / `Token.from_dict` and `SyntaxTreeNode.to_tokens()` round
trips.

## Evidence states

The tool keeps the following states distinguishable:

| State | Meaning |
| --- | --- |
| `inline` | An ordinary inline link `[text](target)`; the target is authored at the occurrence itself and recorded as an `inline_destination` definition source. |
| `resolved` | A reference citation reduced against an effective definition in the full original document. |
| `definition_filtered` | A cut-package classification for a `resolved` reference whose effective definition source region is not inside any selected cut. The target and definition position are still preserved in the ledger. |
| `text_only` | In the recombined text channel the citation survives only as literal syntax (no anchor/link token in that view); the ledger still binds it to the original occurrence and its definition. |
| `unresolved` | The citation had no matching definition at the original parse time, so the parser never produced a link. This is a fact about the original parse, not a missing cut. |

`ProvenancePackage.cut_report()` assigns the package-level state to every
occurrence given the selected line maps.

## Cutting, rearranging and reopening

```python
from markdown_it.provenance import CutSpec, ProvenancePackage, ProvenanceLookback
from markdown_it.tree import SyntaxTreeNode

cuts = [
    CutSpec("note-2", order=1, token_indices=[block_index_b]),  # business order
    CutSpec("note-1", order=2, token_indices=[block_index_a]),
]
package = tool.build_package(ledger, tokens, cuts)

# Save the package (tokens + ledger + selections) and reopen later.
saved = package.to_json()
reopened = ProvenancePackage.from_json(saved)

# Publish-page recombination in business order, then the token-tree restore.
view_tokens = reopened.view_tokens()
restored = SyntaxTreeNode(view_tokens).to_tokens()
html = md.renderer.render(restored, md.options, {})

lookback = ProvenanceLookback(reopened.ledger, reopened)
report = lookback.reconcile_tokens(restored)
assert report.all_anchors_consistent
```

`reconcile_tokens` joins every restored `link_open` carrying `prov_id` back to
the original `Occurrence`, compares the final anchor `href` with the recorded
target and the effective definition target, and reports the original
occurrence/definition positions.  Identity follows the stable id and the
original source region; the current display index or rearrangement order can
never rewrite the reference relation.

For a text-only transport (for example an annotation excerpt re-parsed by a
publish page without the original definitions), use
`ProvenanceLookback.reconcile_text(text, selection)`; it matches
`[text][label]` syntax inside a selection's original line range and reports
`text_only` for originally resolved citations versus `unresolved` for
citations that never had a definition.

## Command line

The same ledger is available from the CLI:

```bash
markdown-it --provenance notes.md > provenance.json
cat notes.md | markdown-it --provenance
```

The output is the JSON-serialized `ProvenanceLedger` (or a `{file, ledger}`
envelope for multiple files).

## Verification fixture

`scripts/verify_reference_provenance.py` runs the complete acceptance
scenario with a document containing:

- two blocks with the same visible link text `项目手册` citing distinct
  definitions `handbook-a` / `handbook-b`;
- the two definitions in an appendix that is not selected by any cut;
- one ordinary inline link as the control;
- one genuinely unresolved reference (`[从未定义][missing-label]`).

It cuts the four annotation blocks, permutes their business order, round-trips
the package through JSON and `SyntaxTreeNode`, renders the recombined page and
asserts that the final anchor order/targets, the original citation lines
(4 and 7) and the definition lines (15 and 16) stay consistent, and that the
three evidence states are reported separately.
