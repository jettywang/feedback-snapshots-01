# Generating two finished styles from one manuscript

A customer-service article is parsed once as the original manuscript and then
produced in two styles:

- a **text-only** product containing just the article words;
- a **structure-preserving** product keeping the approved basic structure
  (headings, paragraphs and inline emphasis), like `scrub!(:whitewash)`.

The two products must be independent: generating either one first must not
remove paragraph format that the other product is allowed to keep, swapping the
generation order must yield the same results, and editing one finished product
must not feed back into the manuscript or the other product.

## The mutable-tree footgun

Every Loofah document, fragment and node is a mutable Nokogiri tree. The
`scrub!` method traverses that tree in place and returns the receiver:

```ruby
manuscript = Loofah.html5_fragment(article_html)
manuscript.scrub!(text_only_scrubber)   # the shared tree is rewritten to text
manuscript.scrub!(:whitewash)          # no paragraphs remain to preserve
```

When the text generation unwraps or removes the paragraph elements of the
shared tree, the later structure generation operates on the already-rewritten
input and occasionally loses the allowed paragraph format. The failure depends
on traversal direction and which nodes the first scrubber changes, which is why
it can look intermittent.

## The supported pattern: one manuscript, one view per product

`Loofah::ScrubBehavior::Node#scrub` (without the bang) duplicates the receiver
and runs the scrubber on the independent copy, returning that copy:

```ruby
manuscript = Loofah.html5_fragment(article_html)

text_view = manuscript.scrub(TextOnlyScrubber.new)
structure_view = manuscript.scrub(BasicStructureScrubber.new)
```

This gives each generation its own view of the manuscript:

- The original `manuscript` is never modified by `scrub`, so both orders
  (text-first or structure-first) produce the same two products.
- Every node passed to a scrubber callback belongs to the returned view's
  document. A recorder can log the exact node objects it changes and assert
  they are the nodes reachable in that product; callback mutations cannot
  reach the manuscript or another view.
- If a scrubber raises part-way through, only the discarded copy is affected.
  The exception propagates to the caller, the manuscript still serializes to
  the original input, and the generation can be retried from the same
  manuscript (with the same or a recovered scrubber).
- Editing a returned product directly (for example appending a correction to
  the text view or inserting a paragraph into the structure view) changes only
  that product. The manuscript and the other product remain intact and can
  still produce a complete preview.

`scrub` is available on documents, document fragments and individual nodes,
for the HTML5, HTML4 and XML entry points, and accepts either a built-in
scrubber symbol or a `Loofah::Scrubber` instance (block or subclass), exactly
like `scrub!`.

## Explicit in-place operation is unchanged

Callers that deliberately want to update the parsed tree in place keep using
`scrub!`; its behavior and return value are unchanged:

```ruby
manuscript.scrub!(:whitewash) # mutates `manuscript` and returns it
node.scrub!(custom_scrubber)  # operates on this node's subtree and returns it
```

Ordinary built-in scrubbers (`:strip`, `:prune`, `:whitewash`, ...) and custom
scrubbers continue to operate on the nodes the traversal hands them, with the
same top-down/bottom-up direction and `CONTINUE`/`STOP` contract.

## Regression coverage

`test/integration/test_article_dual_views.rb` drives the full scenario with a
two-layer article (block paragraphs plus inline `strong`/`em`/`a`, an unsafe
`script`, and attributes that the structure rule removes):

- text-first and structure-first orders, including an edit made to the first
  finished product before the second generation;
- byte/normalized equality of the two products across orders;
- callback node identity and document ownership for fragment, full-document
  and HTML4 entries, including a recording scrubber that stamps every node;
- a scrubber that mutates an earlier node and then raises: the manuscript is
  unchanged, the partial view is not returned, and both products regenerate
  correctly from the same manuscript;
- a second failure/retry after editing a finished product;
- the explicit `scrub!` in-place control group and built-in scrubbers run both
  through `scrub` and directly on a node;
- a characterization test reproducing the original shared-tree symptom
  (destructive in-place text scrub first leaves zero paragraphs for the
  structure pass) alongside the copy-view pattern that avoids it.

Run it with the frozen test environment:

```sh
.feedback/bundle-env exec ruby -Ilib -Itest \
  test/integration/test_article_dual_views.rb --verbose --seed 58486
```
