# Batch import receipt walkthrough

`demo.py` uses only a temporary SQLite database. It imports seven records in
batches of three, with the approved column policy `id`, `env`, `name`, `slot`.

1. The middle batch starts with an approved record, followed by a record that
   violates the `UNIQUE` constraint on `slot`. The batch rolls back: the first
   record is `pending`, the violating record is `rejected`.
2. A record with an `secret` column fails the policy and is `skipped` before it
   ever reaches SQLite.
3. The input is replayed in the same identity and order with the failing value
   fixed. The first batch comes back as `duplicate`, and each reported key is
   looked up again on a freshly opened connection.
4. The policy-excluded row is still absent, so the final table has six rows.

Run it with:

```sh
python batch-receipt-demo/demo.py
```

`expected-output.txt` is the output captured from the run in this workspace.
