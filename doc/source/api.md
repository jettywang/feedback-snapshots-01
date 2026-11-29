# API

The in-toto API provides various functions and {doc}`classes <model>` that you
can use to generate, consume, modify and verify in-toto metadata, as a more
feature-rich, programmable alternative to the {doc}`command line tools
<command-line-tools/index>`.

```{admonition} Cryptographic Signatures
:class: tip

in-toto metadata is signed with cryptographic keys via the *Signer API*
in [securesystemslib](https://github.com/secure-systems-lab/securesystemslib)
Please refer to its [documentation](https://python-securesystemslib.readthedocs.io/en/latest/signer.html)
for details about loading a `Signer` for "Evidence Generation".

Loading verification keys for "Supply Chain Verification" is
documented [in-toto#663](https://github.com/in-toto/in-toto/issues/663).
```

## Evidence Generation

```{eval-rst}
.. autofunction:: in_toto.runlib.in_toto_run
```

```{eval-rst}
.. autofunction:: in_toto.runlib.in_toto_record_start
```

```{eval-rst}
.. autofunction:: in_toto.runlib.in_toto_record_stop
```

```{eval-rst}
.. autofunction:: in_toto.runlib.in_toto_match_products

```

## Supply Chain Verification

```{eval-rst}
.. autofunction:: in_toto.verifylib.in_toto_verify
```

## Metablock to DSSE Migration

The `in_toto.migration` package provides a phased facade for deployments
moving from the legacy Metablock format to DSSE while the archive keeps
serving both generations. It exposes a format-agnostic material view,
an independent migration signer that preserves the original signature
and content identifier, and a single verification entry point whose
deployment mode and verification status are explicit.

See `demo/migration` for a runnable two-generation example and
`demo/migration/STATUS_GUIDE.md` for a status-by-status explanation.

```{eval-rst}
.. autoclass:: in_toto.migration.MigrationGateway
   :members:
```

```{eval-rst}
.. autoclass:: in_toto.migration.MaterialView
   :members:
```

```{eval-rst}
.. autofunction:: in_toto.migration.migrate_metablock
```

```{eval-rst}
.. autofunction:: in_toto.migration.load_material
```

```{eval-rst}
.. autoclass:: in_toto.migration.VerificationMode
   :members:
```

```{eval-rst}
.. autoclass:: in_toto.migration.VerificationStatus
   :members:
```
