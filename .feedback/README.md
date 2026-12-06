# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= test.py::TOTPExampleValuesFromTheRFC::test_match_rfc test.py::HOTPExampleValuesFromTheRFC::test_match_rfc test.py::TOTPTimezones test.py::TOTPTimecode
```

Measured on macOS in 0.394 seconds. Tests use local fixtures and require no external service.

## HOTP migration counter provenance regression

`test_hotp_migration.py` (with the shared scenario harness `hotp_migration_lab.py` and the `HOTPMigrationCounterRegressionTest` class in `test.py`) covers the two-batch HOTP enrollment migration:

```sh
.venv/bin/python -m pytest -q -o addopts= test_hotp_migration.py
.venv/bin/python -m pytest -q -o addopts= test.py::HOTPMigrationCounterRegressionTest
```

The scenario drives two local device records through the real `pyotp.HOTP`/`parse_uri` path: device A has an explicit registration counter (`initial_count=100`) and business progress (next cursor 5) whose verification commit is paused while its historical registration is re-imported, then the commit flushes; device B was never verified and its registration omits `counter`, so PyOTP derives the default `initial_count=0`. The tests assert the actual `counter=` handed to `HOTP.verify` and the absolute `generate_otp` input (105/106/107 for A), the persisted checkpoints, and the next verification. `WrongRollbackImporter` is the built-in wrong-rollback control: the same invariants must fail on it (and the shallow initial-value-only check stays green), proving the regression has teeth.
