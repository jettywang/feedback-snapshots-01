# Style-map provenance and publication classification

This drill exercises the real Mammoth conversion chain
(`mammoth.convert_to_html` -> `options.read_options` -> `docx.read` ->
`conversion.convert_document_element_to_html`) on a small document whose
paragraphs share the same HTML tag name (`<p>`) in most stages, so appearance
alone cannot tell them apart; the audit distinguishes them by Word style,
rule source, class attribute and, above all, by publication level.

The scenario:

- The Word document declares a paragraph style whose displayed name is
  `Internal Note` (style ID `InternalNote`); another paragraph has no style.
- The document also carries an embedded style map
  (`p[style-name='Internal Note'] => p`), while the site passes its own
  `style_map` (`p[style-name='Internal Note'] => div.internal-note`).
- The site mapping is then disabled with `disabled_style_mappings`,
  so the embedded rule applies again.
- A separate run uses a site mapping that does not match the document's
  `Internal Note` style, which exercises the normal default path.

For each stage the script records:

1. The Word style actually read from `word/styles.xml` and `word/document.xml`
   (`style_id`, `style_name`, and how the style resolved).
2. The combined mapping table: source (`custom` / `embedded` / `default`),
   original priority (zero based position in the combined map), and whether
   the rule is enabled.
3. Why each candidate did or did not apply, and which rule actually won.
4. The HTML path / final node type that the downstream converter produced.
5. The publication level, which comes only from the original Word label. It
   is never inferred from the mapping or the HTML tag.

## Run

```sh
.venv/bin/python examples/style_classification/style_classification_rehearsal.py
```

The command prints a per-stage report and exits non-zero if an assertion
fails.
