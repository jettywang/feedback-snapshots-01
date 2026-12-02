# Reproducible bytecode acceptance check

This directory contains the end-to-end scenario for the optional
reproducible bytecode compilation mode added to
`installer.destinations.SchemeDictionaryDestination`
(`reproducible_bytecode=True`) and the `--reproducible-bytecode` CLI flag.

## Run

```sh
./verification/run_check.sh
# or with a specific interpreter:
PYTHON=/path/to/python3.12 ./verification/run_check.sh
```

The script builds a small wheel with one package routed to `purelib` and
one to `platlib`, installs it into two different staging `destdir` roots
against one shared deployment scheme mapping at optimization levels `0` and
`1`, and then:

- gives the staged sources different mtimes and recompiles through the
  destination;
- reads the generated `.pyc` files directly (magic, invalidation flags,
  marshalled code object `co_filename`, SHA-256 digest);
- asserts matching artifacts are byte-identical across roots, use
  content-hash invalidation, embed the formal scheme paths (never the
  staging roots), and that level `0`/`1` artifacts differ for an
  assertion-bearing module;
- imports both packages from each staged tree in fresh interpreters;
- builds a second wheel changing one source item and asserts only that
  module's artifacts change while every other artifact stays identical;
- edits one installed source in place and confirms import-time hash
  invalidation picks up the change;
- checks the default timestamp-based install, the RECORD contract (source
  rows only, no `.pyc` rows), a `destdir`-less install, and the CLI flag.

It exits non-zero on any failed check and writes
`receipts/reproducible-bytecode.json` with the full per-check verdict (the
last run on CPython 3.12 reports `PASS 66/66`; the scenario also passes on
CPython 3.10 and 3.13). A permanent pytest regression suite lives in
`tests/test_reproducible_bytecode.py` (`pytest tests/test_reproducible_bytecode.py`).

The mechanism is PEP 552 checked-hash bytecode
(`py_compile.PycInvalidationMode.CHECKED_HASH`): the pyc header stores a
hash of the source bytes instead of mtime/size, so the artifact is a
function of the actual source contents, the optimization level and the
interpreter version; the embedded filename is still the deployment scheme
path computed from `scheme_dict`.
