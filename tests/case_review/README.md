# Unique-index case review

This package helps a case reviewer decide which records can be treated as the
same business object, using **evidence from the database itself** rather than
guessing from column names. It does not modify the reviewed database and it
does not change sqlite-utils; the shipped `Table.indexes` brief interface is
left intact and this package builds a fuller view on top of the same public
API.

## What the brief interface cannot tell you

`db.table(name).indexes` returns one `Index(seq, name, unique, origin,
partial, columns)` tuple per index. For a realistic schema it leaves three
questions unanswered:

- An **expression index** such as `lower(tax_id)` reports `columns=[None,
  'region']` - the `None` hides the actual expression and the column it reads.
- `partial=1` only says *some* `WHERE` exists; the predicate text and which
  rows fall inside or outside the index are not exposed.
- Nothing proves which rows the engine actually rejects.

## Evidence this package collects

`collect_index_evidence(db, table)` returns one `IndexEvidence` per unique
index, combining three independent, re-checkable sources:

1. `PRAGMA index_list` - the `unique`, `origin` and `partial` flags.
2. `PRAGMA index_xinfo` plus the parsed `sqlite_master` `CREATE` statement -
   the exact key columns **or expressions**, ordering, collation, every
   referenced column and the partial-index `WHERE` clause.
3. Live enforcement probes - real, fully parameterized `INSERT` statements run
   inside a `SAVEPOINT` that is always rolled back:
   - a row that collides on every key entry while staying inside the index
     scope must be rejected (`IntegrityError` text retained);
   - for a partial index, a row that keeps the colliding key but fails the
     `WHERE` predicate is expected to be **allowed**, proving rows outside the
     predicate need other evidence.

Probe `bound parameters` are recorded so every statement can be re-run by
hand. Neutral values (NULL, or a typed placeholder for NOT NULL columns) are
used for columns unrelated to the target index, so an observed rejection names
the index under review rather than a different constraint.

## Running it

```sh
# Built-in sample database (one partial + one expression unique index):
python -m tests.case_review.demo

# Your own on-disk database and table:
python -m tests.case_review.demo path/to/file.db table_name

# Independent cross-check of the same metadata via the existing CLI:
sqlite-utils indexes path/to/file.db table_name
sqlite-utils schema path/to/file.db table_name
```

## Why out-of-scope rows need other evidence

A partial unique index only constrains rows matching its `WHERE`. In the
sample, two rows share `biz_no = 'B-001'`, but only the `status = 'active'`
row is inside `u_biz_no_active`; the `closed` row is outside it and a
duplicate insert there succeeds. Concluding those two records are (or are not)
the same object therefore cannot rely on that index alone - the report lists
the out-of-scope rows explicitly so a reviewer can bring separate evidence.
