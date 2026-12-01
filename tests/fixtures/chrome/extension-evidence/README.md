# Fictional extension evidence archive (Hindsight test fixture)

Small synthetic Chrome profile copy used by
`tests/test_extension_version_evidence.py`. It contains no real user data.

- `Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0.0_0/manifest.json` — older
  version directory left behind by an upgrade.
- `Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/2.0.0_0/manifest.json` — newer
  version directory.
- `Secure Preferences` — exactly one `extensions.settings.aaaaaaaa...` entry,
  with legacy `state: 1` (Enabled) and a cached manifest declaring version
  `2.0.0`. This is the configuration source layer, kept separate from the
  on-disk manifests.

The same id therefore has three version declarations across two source layers
(two disk manifests + one config-cached manifest) and one explicit enablement
setting. Swapping directory enumeration order must not change the parsed
evidence or the report.
