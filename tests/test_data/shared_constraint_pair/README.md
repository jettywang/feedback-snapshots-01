# Shared constraint sample pair

`app-a` and `app-b` compile to the same normalized pin text while only
`app-b`'s constraint entry is applied. `app-a`'s entry is inert because
`small-fake-b` is not selected.

`app-a/constraints.txt` and `app-b/constraints.txt` share a filename but not
their content. The review groups entries by content digest, so "same filename"
does not turn two different declarations into one shared entry.

Used by `tests/test_review.py::test_sample_pair_identical_text_but_separate_scope`.
The test passes the `app-a` constraint file through `--config` so the fixture
stays independent of the checkout path.
