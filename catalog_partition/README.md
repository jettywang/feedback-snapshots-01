# catalog_partition

Two defusedxml reading paths for the same short supplier catalog, unified on
one partition authorization check. This is the self-contained regression
artifact for feedback job 58425 (base question FB-20261130-SEC-JW-047).

## Scenario mapping

The prompt is written as a catalog-ingestion story; the concrete XML contract
implemented and verified here is:

- **Project directory / catalog** — an ordinary XML document rooted at
  `<catalog>` (fixture: `fixtures/short_catalog.xml`).
- **Two suppliers' blocks / partitions** — `<block partition="...">` elements,
  each with its own legal namespace bindings and its own admission license in
  `policy.CANONICAL_LICENSES`.
- **Whole-tree entry ("一处读整棵树")** — `ingest.parse_tree`: defusedxml
  parses the full document (`defusedxml.ElementTree.fromstring` / `parse`),
  then every direct child of a partition block is checked.
- **Segment entry ("另一处逐段把获准项交给入库作业")** —
  `ingest.parse_stream`: `defusedxml.ElementTree.iterparse` start/end events
  with a block stack; each entry is evaluated at its `end` event and approved
  `Delivery` snapshots are handed to an `IngestSink` (or callable) immediately.
- **Unified partition check** — both entries call
  `policy.CatalogPolicy.authorize(partition_id, expanded_clark_name)`.
  Admission requires the expanded namespace to match the partition's licensed
  namespace **and** the expanded local name to be in that partition's admitted
  set. Lexical prefixes are never used for the decision.
- **Same prefix, two materials** — the canonical fixture declares
  `xmlns:cat="urn:catalog:partition:alpha"` on the first block and later
  `xmlns:cat="urn:catalog:partition:beta"` on the second. The same serialized
  `cat:entry` spelling therefore expands to two different names and is decided
  by each block's own license.
- **Shared catalog item elsewhere** — the `common` block
  (`urn:catalog:partition:common`, prefix `com`) holds `C-201` (`entry`) and
  `C-202` (`shared`), decided by the common license.
- **Delivery timing / non-retroactivity** — the stream delivers only at the
  entry `end` (fields complete) and returns frozen `Delivery` snapshots; a
  later block rebinding the prefix cannot relabel or revise earlier reports.

## Canonical short directory — real decisions

| Candidate | Expanded name | Partition license | Decision | Delivered key |
|---|---|---|---|---|
| `A-101` | `{urn:catalog:partition:alpha}entry` | alpha admits `entry` | approved | `alpha:A-101` (#1) |
| `A-102` | `{urn:catalog:partition:alpha}entry` | alpha admits `entry` | approved | `alpha:A-102` (#2) |
| `A-103` | `{urn:catalog:partition:alpha}draft` | alpha does not admit `draft` | rejected | — |
| `C-201` | `{urn:catalog:partition:common}entry` | common admits `entry` | approved | `common:C-201` (#3) |
| `C-202` | `{urn:catalog:partition:common}shared` | common admits `shared` | approved | `common:C-202` (#4) |
| `B-301` | `{urn:catalog:partition:beta}entry` | beta admits only `listing` | rejected | — |
| `B-302` | `{urn:catalog:partition:beta}listing` | beta admits `listing` | approved | `beta:B-302` (#5) |
| `B-303` | `{urn:catalog:partition:beta}entry` | beta admits only `listing` | rejected | — |

Both entries therefore deliver exactly the same five items in document order.
The deliberately broken `stubs.naive_prefix_stream` (raw SAX qnames,
prefix-only table, start-event early delivery) instead reports
`alpha:A-101, alpha:A-102, common:C-201, common:C-202, beta:B-301, beta:B-303`
with empty fields — the exact counterexample from the task review.

## Equivalent prefix spellings

`render.render_catalog(model, style, layout)` emits the same logical catalog
as four byte-different but information-equivalent ordinary XML documents:

- `rebind_shared_prefix` — the canonical same-prefix rebinding (shipped fixture);
- `distinct_prefixes` — unique prefixes (`alpha:`, `common:`, `beta:`) declared on the root;
- `default_namespaces` — per-block default xmlns, unprefixed names;
- `renamed_shared_prefix` — same rebinding with the reused prefix renamed `pz`.

All four must yield the oracle scope through both entries; the test suite
parametrizes every style over several whitespace layouts and chunked reads.

## Protection settings

Both entries build on `defusedxml.ElementTree` and forward the caller's
`forbid_dtd` / `forbid_entities` / `forbid_external` flags (defaults match
defusedxml: `False / True / True`). A caller-supplied `parser` instance is
used verbatim, so the caller's parsing-protection configuration is preserved
rather than replaced. The core scenario fixtures are plain XML with no DTD;
`tests.py` additionally proves defused's entity declaration guard fires on
both entries and that caller flags reach the constructed `DefusedXMLParser`.

## Run

```sh
# from the repository root (the defusedxml checkout)
.venv/bin/python -m pytest -q -o addopts= -p no:cacheprovider catalog_partition/
.venv/bin/python -m catalog_partition.demo
```

The demo prints the item-by-item deliveries from both entries and exits 0 only
when tree, stream, sink and the independent model oracle all agree.

## Layout

- `policy.py` — `PartitionLicense`, `CatalogPolicy.authorize` (the one shared check), canonical licenses/namespaces.
- `model.py` — `CatalogModel` source data, frozen `Delivery`, `oracle_deliveries`, `EXPECTED_KEYS`.
- `render.py` — equivalent prefix/layout renderers.
- `ingest.py` — `parse_tree`, `parse_stream`, `IngestSink`, `build_delivery`, `release_consumed`; aliases `read_catalog_tree` / `read_catalog_segments`.
- `compare.py` — order/key/expanded-field mismatch comparison.
- `stubs.py` — `naive_prefix_stream` regression target for the prefix-early mistake.
- `tests.py` — 30 checks (collected because the repository `setup.cfg` sets `python_files = tests.py`).
- `fixtures/short_catalog.xml` — the same short directory handed to both entries.
- `demo.py` / `__main__.py` — runnable evidence entrypoint.
