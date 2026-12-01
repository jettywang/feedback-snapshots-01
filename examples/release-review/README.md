# Release review sample pair

These two applications compile to the same pin text:

```
small-fake-a==0.1
small-fake-with-deps==0.1
```

Only `app-b` is covered by its constraint file. `app-a` has a config-supplied
constraint entry too, but `small-fake-b` is not selected, so that entry is
inert. This is the point of the review: identical text, different effective
scope.

```console
$ ./run.sh
```

`run.sh` uses `python -m piptools compile` and `python -m piptools review`,
so it works from a development checkout without reinstalling the console
scripts.

`pip-compile-review` reports both locks as having the same pin text, then prints
the effective scope for each declaration. The entry for
`app-b/constraints.txt` is marked as covering only `app-b`; `app-a`'s entry is
shown as present but not applied. The report prints a command for checking
`app-a` against the same entry with a fresh trace.

The two constraint files share a filename but not content, so the review keeps
them as separate entries (identified by path and content digest).
