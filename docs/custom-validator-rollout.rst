Custom Validator Class Enablement and Rollback Runbook
=======================================================

.. note::

   This runbook is for the build-group projects that pass their own schema
   validation class with ``--validator-class '<package>:<class>'``. It is
   written for deployers and approvers: every claim below is backed by the
   executable drill kit under ``drills/custom_validator/`` and the evidence
   it writes to ``drills/custom_validator/evidence/``.

   Verified against ``check-jsonschema`` 0.40.0 and ``jsonschema`` 4.26.0
   (the pinned local baseline in ``.feedback/requirements.txt``).

1. Executive Summary
--------------------

- The custom class is loaded **once per CLI invocation**, while Click converts
  the ``--validator-class`` value, before any schema is read. A bad specifier
  is a usage error (exit code 2); a class that resolves but cannot be adapted
  or initialized fails the run (exit code 1) and is **fail-closed** — the
  tool never silently reruns with the built-in validator.
- The class participates by replacing keyword validators in the effective
  validator's ``VALIDATORS`` mapping (for example a custom ``properties``
  rule). check-jsonschema additionally wraps the class for the configured
  regex variant (``pattern`` / ``patternProperties``) and, when
  ``--fill-defaults`` is used, for default filling.
- The approval-critical finding from the drill: a custom keyword callback is
  **not** guaranteed to run inside ``$ref`` sub-rules. When a referenced
  schema (especially an external file) declares a known ``$schema``,
  ``jsonschema``'s ``Validator.evolve`` re-selects the stock draft class via
  ``validator_for(target, default=<custom>)`` and the custom callbacks are
  dropped for that sub-rule. Internal ``#/...`` fragments and referenced
  schemas without ``$schema`` keep the custom class. The drill matrix makes
  this visible per branch.
- New in this baseline: ``--explain-validation`` prints the effective dialect,
  requested/effective validator class, non-library keyword callbacks, and
  active format checks to stderr. Build failures of a supplied class emit the
  stable token ``state=custom-validation-not-run`` so logs can distinguish
  "custom validation did not run" from "the old built-in path ran and passed".
- Rollout is opt-in per project and gated on the project's own drill evidence.
  If evidence is incomplete or inconsistent, **keep the production original
  configuration** (no ``--validator-class``); the old path is the documented
  safe baseline.

2. When the Tool Loads the Custom Class
---------------------------------------

The load sequence, in execution order:

1. **CLI parse / parameter conversion** —
   ``check_jsonschema.cli.param_types.ValidatorClassName.convert``
   (``src/check_jsonschema/cli/param_types.py:74``) parses
   ``<package>:<class>`` with a strict regex, calls
   ``importlib.import_module(pkg)`` and resolves the attribute chain, and
   requires the result to be a class. Failures here are Click usage errors
   with exit code 2 and messages such as ``'pkg' was not an importable
   module`` or ``'cls' was not resolvable to a class in 'pkg'``. The original
   specifier is attached to the resolved class as
   ``_check_jsonschema_validator_spec`` so diagnostics do not lose the name
   after ``jsonschema.validators.extend`` produces
   ``jsonschema.validators.create.<locals>.Validator``.
2. **Mode gate** — ``ParseResult.set_validator``
   (``src/check_jsonschema/cli/parse_result.py:87``) rejects
   ``--validator-class`` unless the schema mode is ``--schemafile``. Combining
   it with ``--builtin-schema`` or ``--check-metaschema`` exits 2 with
   ``--validator-class can only be used with --schemafile for schema loading``.
   Note that step 1 (the import) has already happened, so the class module may
   execute import-time side effects even though validation never uses it —
   this is the "config read but unused" drill state.
3. **Loader construction** — ``build_schema_loader``
   (``src/check_jsonschema/cli/main_command.py:308``) passes the class and
   the raw specifier to ``SchemaLoader``
   (``src/check_jsonschema/schema_loader/main.py:75``).
4. **Validator construction (lazy, cached)** — ``SchemaLoader._get_validator``
   (``src/check_jsonschema/schema_loader/main.py:160``), cached per loader,
   reads and parses the schema, derives the dialect with
   ``jsonschema.validators.validator_for(schema)``, builds the format checker
   and the ``referencing`` registry (``src/check_jsonschema/schema_loader/resolver.py:14``),
   and then:

   - with no custom class: selects the dialect class and runs the schema
     metaschema check (``_check_schema``);
   - with a custom class: uses it directly and **skips**
     ``check_schema`` on the assumption that the user accepts a
     non-conforming schema/validator.

   It then applies the optional ``_extend_with_default`` wrapper and the
   always-applied ``_extend_with_pattern_implementation`` wrapper, builds the
   ``ValidationProfile``, and instantiates the validator with
   ``schema``, ``registry=...`` and ``format_checker=...``.
5. **Rule execution** — ``SchemaChecker._build_result``
   (``src/check_jsonschema/checker.py:113``) calls
   ``validator.iter_errors(instance)`` per instance file. Every keyword
   callback in the effective class's ``VALIDATORS`` mapping participates,
   including callbacks reached through ``descend`` and ``$ref`` resolution.

3. Which Rules the Custom Class Participates In
-----------------------------------------------

- A class produced by ``jsonschema.validators.extend(BaseDraft, {"keyword":
  callback})`` carries the base draft's full ``VALIDATORS`` mapping with the
  supplied callables replacing the named keywords (or added for custom
  keywords). check-jsonschema copies that mapping again when it applies its
  regex wrapper, so the build-group callbacks survive into the root
  validator. The ``--explain-validation`` profile lists every non-jsonschema
  keyword callback with its rule name and location under
  ``keyword_callbacks``.
- check-jsonschema's own adaptations are also listed and must not be confused
  with the build-group class:

  - ``pattern`` / ``patternProperties`` ->
    ``check_jsonschema.regex_variants.*`` (selected by ``--regex-variant``,
    default ECMAScript via ``regress``);
  - ``properties`` -> the default-filling wrapper only when
    ``--fill-defaults`` is set (the CLI help already warns that this may
    conflict with third-party validators).

- **Format enhancements are a separate channel.** The format checker is
  built once per run and copied into evolved sub-validators (it is an init
  field propagated by ``Validator.evolve``). Therefore the check-jsonschema
  enhancements (``date-time`` -> RFC 3339 implementation, ``time`` ->
  ISO 8601 time implementation, ``regex`` -> the configured regex variant)
  and any ``--disable-formats`` choices apply consistently to root and
  referenced sub-rules even when the keyword class switches. The profile
  lists all active ``format_checks``.

4. Authorization Consistency: Main Rule vs Referenced Sub-Rules
---------------------------------------------------------------

The approval must verify the exact segment where the custom authorization
choice is applied. The runtime chain for a ``$ref`` is:

``_keywords.ref`` -> ``Validator._validate_reference`` ->
``referencing`` registry lookup -> ``Validator.descend(resolved.contents)`` ->
``Validator.evolve(schema=<target>)`` ->
``jsonschema.validators.validator_for(target, default=self.__class__)``.

``validator_for`` returns the stock validator registered for the target's
``$schema`` URI when that URI is a known draft; the ``default`` (the adapted
custom class) is used only when the target has no ``$schema`` or an unknown
one. Consequences observed by the drill (see
``drills/custom_validator/evidence/drill-evidence.json``):

.. list-table:: Authorization consistency matrix from the drill fixtures
   :header-rows: 1
   :widths: 30 24 30 16

   * - Reference branch
     - Target ``$schema``
     - Class chosen for the sub-rule
     - Recorder authz callback
   * - root main rule ``title``
     - root ``2020-12``
     - adapted custom class (root itself)
     - ACTIVE
   * - ``branch_internal_fragment`` (``#/$defs/...``)
     - none
     - adapted custom class (default)
     - ACTIVE
   * - ``branch_external_no_dialect``
     - none
     - adapted custom class (default)
     - ACTIVE
   * - ``branch_external_same_dialect``
     - ``.../draft/2020-12/schema``
     - stock ``Draft202012Validator``
     - **NOT INVOKED**
   * - ``branch_external_draft7``
     - ``.../draft-07/schema#``
     - stock ``Draft7Validator``
     - **NOT INVOKED**

On the marker instance (a ``FORBIDDEN`` title in every branch), the enabled
run exits 1 with exactly three ``BUILD_GROUP_AUTHZ_DENIED`` decisions — root
title, internal fragment, dialect-less external ref — while the two
dialect-declaring external branches pass. The rollback run without the flag
exits 0 and reports ``validation done`` for the same instance: the old path
passes the content that the custom rule exists to reject.

**Approval rule:** for each build-group project, run the drill against the
project's real schema/reference topology and require
``consistent_authorization_across_refs=true`` (or an explicitly approved
remediation). A green generic drill on the kit fixtures is necessary but not
sufficient.

Remediation options when the matrix shows ``NOT INVOKED`` branches:

1. **Register the authorization class for the dialect URI(s)** used by the
   referenced resources, e.g. decorate/register the build-group validator with
   ``jsonschema.validators.validates("https://json-schema.org/draft/2020-12/schema")``
   (the registration key is the metaschema ``$id``). The registration runs at
   module import, which happens during CLI conversion because
   ``--validator-class`` imports the module. Verify with the drill's callback
   log that every branch then reports the recorder/authz callable. Note this
   is process-global for the CLI invocation and the registered class must
   itself carry the required rules; re-check regex/format behavior via the
   explain profile.
2. **Constrain the rollout scope** to projects whose references are internal
   fragments or dialect-less resources (the ACTIVE rows), and keep the
   original configuration for projects with cross-dialect external refs.
3. **Add an independent authorization gate** outside the validator-class
   mechanism (a separate policy check in CI or a service) so the decision does
   not depend on class propagation through ``$ref``.
4. Do **not** rely on silently falling back to the built-in validator after a
   custom-class failure; that would convert a broken authorization control
   into a bypass. The tool is intentionally fail-closed.

5. Explainability Output
------------------------

Pass ``--explain-validation`` (new in this baseline) to print the effective
selection to **stderr**; the normal reporter output on stdout and the exit
code are unchanged. With ``--output-format json`` the JSON result still goes
to stdout and the profile remains on stderr. Example fields:

- ``schema_mode`` / ``schema_path`` — ``filepath``, ``builtin`` or
  ``metaschema`` and the schema location.
- ``dialect_uri`` and ``dialect_validator`` — the root schema's declared
  ``$schema`` and the class ``validator_for`` would resolve (or
  ``(not declared ...)`` with the latest-draft default).
- ``validator_selection`` — ``custom-class`` or ``builtin-dialect``.
- ``validator_requested`` — the exact ``<package>:<class>`` text from the
  command line (preserved even though ``extend`` renames the runtime class).
- ``validator_effective`` — the class actually instantiated after adaptation.
- ``adaptation_wrappers`` — ``fill-defaults:properties`` and
  ``pattern-keywords:<variant>``.
- ``keyword_callbacks`` — every non-jsonschema rule callback with
  ``rule=<keyword> callback=<dotted callable> (<origin>)``; this is the
  definitive list of rule positions the custom class enters.
- ``formats_enabled`` / ``regex_variant`` / ``formats_disabled`` and
  ``format_checks`` — the active format checker inventory, including the
  check-jsonschema enhancements.

The same profile object is available as ``SchemaLoader.selection_profile``
for programmatic/drill use and serializes via ``ValidationProfile.to_dict()``.

6. Load-Failure Records and State Distinction
---------------------------------------------

The rollout log must let an on-call engineer distinguish four states. The
drill captures all four with evidence files:

.. list-table:: Four observable states and their log signatures
   :header-rows: 1
   :widths: 18 26 34 14 12

   * - State
     - How it is produced
     - Exit code / log signature
     - Rule callbacks
     - Verdict
   * - Custom active
     - flag accepted and validator built
     - stderr profile ``validator_selection: custom-class``
     - recorder JSONL ``callback`` events
     - exit 0/1 per validation; reporter output
   * - Config read but unused
     - specifier imported, mode gate rejects (or otherwise not wired)
     - exit 2, ``--validator-class can only be used with --schemafile``;
       JSONL only ``module-loaded``
     - none
     - no validation run
   * - Load/init failed — custom not run
     - module resolves but class is incompatible or validator build raises
     - exit 1; stable marker
       ``[check-jsonschema validator load failure] status=failed state=custom-validation-not-run ...``
       plus ``Error: Unexpected Error building schema validator`` and traceback
     - JSONL only ``module-loaded``
     - no success line; run failed closed
   * - Old path pass (rollback)
     - flag absent
     - stderr profile ``validator_selection: builtin-dialect``; stdout
       ``ok -- validation done``
     - recorder module never imported
     - exit 0

Parse-time spec failures (bad syntax, missing module, missing attribute,
non-class) remain Click exit-2 usage errors with specific messages from
``ValidatorClassName``; the drill's ``config-read-unused`` and manual tests
cover the adjacent import/attr cases. Grep tokens for log aggregation:
``check-jsonschema validation selection``,
``validator_selection: custom-class``,
``validator_selection: builtin-dialect``, and
``state=custom-validation-not-run``.

7. On-Call Drill Procedure
--------------------------

The drill kit is self-contained and uses a call-recording local class; no
external service is required.

.. code-block:: sh

   # from the repository root
   .venv/bin/python drills/custom_validator/run_drill.py

The runner executes five subprocess scenarios (standard enable on the bad and
good instances, config-read-unused, init-failure, rollback-old-path), builds
the consistency matrix with the same ``validator_for`` rule jsonschema uses,
and writes:

- ``drills/custom_validator/evidence/drill-report.txt`` — human report with
  the matrix and every expectation check;
- ``drills/custom_validator/evidence/drill-evidence.json`` — full evidence
  (args, exit codes, stdout/stderr, events, matrix, checks);
- ``drills/custom_validator/evidence/calls/*.jsonl`` — raw recorder events.

The script exits 0 only when all drill expectations are observed. For a real
project rollout, copy the kit's fixture pattern and point the scenarios at
the project schema and representative instances (or run the manual commands
in ``drills/custom_validator/README.md`` with ``RECORDER_LOG`` set), then
archive the generated evidence with the approval ticket.

The three mandatory drill cases from the rollout request map one-to-one:

1. **Standard enable** — ``standard-enable`` + ``standard-enable-good``:
   actual rule callback positions and final decisions are recorded.
2. **Config read but unused** — ``config-read-unused``: import side effect
   only, zero callbacks, usage guard.
3. **Initialization failure** — ``init-failure`` with
   ``recording_validator:IncompatibleValidator``: the not-run marker and
   fail-closed exit.

The ``rollback-old-path`` scenario supplies the "normal pass via the old
approach"对照 evidence required by the approver.

8. Enablement Plan (Deployer Reviewable)
----------------------------------------

Prerequisites:

- The custom class lives in a package importable by the exact Python
  environment that runs check-jsonschema (CI image, pre-commit hook env, or
  the on-call venv). Pin the package version; review the class source and
  confirm it is built with ``jsonschema.validators.extend`` or otherwise
  implements the ``jsonschema.protocols.Validator`` protocol.
- Run the drill in the target environment (same Python, same dependency
  lockfile) and archive ``drill-evidence.json``.
- For each target project, produce the consistency matrix against its real
  schema and all local/remote ``$ref`` targets (remote refs require network
  or cached schemas; run with the same cache settings as CI).

Recommended rollout stages:

1. **Shadow run (non-blocking).** Add the flag to a separate CI job/step that
   is allowed to fail (GitHub Actions ``continue-on-error: true``; GitLab
   ``allow_failure: true``) or a manual on-call run, always with
   ``--explain-validation``. Compare its verdict and callback log against the
   old-path job for the same instances.
2. **Approval gate.** The approver reviews the evidence pack and signs the
   checklist in section 10 per project, explicitly ruling on the main-rule
   vs sub-rule authorization choice.
3. **Blocking enablement.** Add ``--validator-class '<pkg>:<Class>'
   --explain-validation`` to the project's check-jsonschema invocation:

   - direct CI: install the validator package alongside
     ``check-jsonschema`` and add the arguments to the existing command;
   - pre-commit: in the project's ``.pre-commit-config.yaml``, add the
     arguments to the hook's ``args`` and make the class importable in the
     hook environment via
     ``additional_dependencies: ['<validator-pkg>==<x.y.z>']`` on the
     ``check-jsonschema`` hook entry (or use a ``repo: local`` hook with
     ``language: system`` in an environment where the class is installed).
     Keep ``--explain-validation`` so stderr profiles are captured in CI
     logs/artifacts.

4. **Observe.** Keep the explain output and recorder/audit logs for the
   first runs; confirm the profile lists the expected callbacks and the
   ``state=custom-validation-not-run`` token never appears.

Example CI command:

.. code-block:: sh

   python -m pip install 'check-jsonschema==0.40.0' 'build-group-validators==1.2.3'
   check-jsonschema \
     --schemafile schemas/pipeline.schema.json \
     --validator-class 'build_group.validators:AuthzValidator' \
     --explain-validation \
     --output-format json \
     examples/

9. Rollback Plan
----------------

The feature is a single opt-in argument; rollback is a configuration revert,
not a code change.

**Level 1 — immediate flag removal (seconds, restores the old path):**

- CI: remove ``--validator-class '<pkg>:<Class>'`` (and optionally
  ``--explain-validation``) from the check-jsonschema command or workflow
  variable; rerun the job.
- pre-commit: delete the ``--validator-class ...`` entry from the hook's
  ``args`` in ``.pre-commit-config.yaml`` and commit/revert the MR. The
  ``additional_dependencies`` entry may stay (harmless) or be removed.
- Local/on-call: rerun the same command without the flag.

Verify rollback by checking the stderr profile contains
``validator_selection: builtin-dialect`` and the run reaches
``ok -- validation done`` (or the pre-existing stock validation failures,
which are the original production behavior). Save this profile as the
rollback evidence; the drill's ``rollback-old-path`` scenario is the
automated version of this check.

**Level 2 — revert the configuration change:** revert the MR/commit that
added the flag (and any pinned dependency additions) so the production
configuration is exactly the previous reviewed state.

**Incident semantics:** if an enabled run emits ``state=custom-validation-not-run``
or exits 1 with the build error, the custom authorization check did not run
and the pipeline is failing closed. Do not "fix" this by adding an automatic
fallback; apply Level 1 rollback to restore throughput, keep the failed
stderr/log as the incident record, and rerun the drill/init-failure scenario
in a stable environment before re-enabling.

**When evidence is insufficient, preserve the original production config:**

- If the drill cannot be run in the target environment, the project's real
  ref topology cannot be fully enumerated, the matrix contains unresolved
  ``NOT INVOKED`` branches without an approved remediation, or the recorder
  evidence is missing/ambiguous, do not merge the enablement change. Leave
  the production arguments exactly as they are today (no
  ``--validator-class``).
- The original configuration is the version in git before the enablement MR;
  keep the MR open as draft or close it, and track the missing evidence as
  the blocker. Re-run the drill after the environment/topology question is
  resolved.
- This is the default safe posture: the old built-in dialect path is the
  configuration production already runs and trusts; the custom class is only
  adopted where the callback-level evidence proves the authorization choice
  is consistent for every rule segment that matters.

10. Approver Checklist
----------------------

- [ ] The ``<package>:<class>`` specifier imports in the production runtime
      (same Python/dependencies as CI/pre-commit) and resolves to a class.
- [ ] The drill's three mandatory scenarios and the rollback baseline all
      self-check ``PASS``; ``drill-evidence.json`` and raw call logs are
      attached to the approval ticket.
- [ ] The consistency matrix was generated from the **project's** schema and
      refs; every authorization-relevant main rule and ``$ref`` sub-rule
      shows the custom callback ACTIVE, or each ``NOT INVOKED`` branch has a
      documented, tested remediation (dialect registration / scope reduction
      / independent gate).
- [ ] ``--explain-validation`` output matches expectations: correct
      ``dialect_uri`` / ``dialect_validator``, ``validator_selection:
      custom-class``, the exact requested specifier, and the expected
      ``keyword_callbacks`` and ``format_checks``.
- [ ] The init-failure record contains ``state=custom-validation-not-run``
      and exit 1; the team knows this is fail-closed and that no old-path
      pass is substituted.
- [ ] The rollback procedure was executed once in a rehearsal and produced a
      ``builtin-dialect`` profile / successful old-path verdict.
- [ ] The validator package version is pinned and the config change is
      revertible by a single MR revert; log capture for stderr profiles is
      enabled in CI.
- [ ] If any item is unchecked, production keeps the original configuration
      (section 9).

Appendix A — Artifacts and Code Map
-----------------------------------

- Drill kit: ``drills/custom_validator/`` (``run_drill.py``,
  ``recording_validator.py``, ``fixtures/``, ``README.md``).
- Generated evidence: ``drills/custom_validator/evidence/drill-report.txt``,
  ``drill-evidence.json``, ``calls/*.jsonl``.
- Explainability model/rendering:
  ``src/check_jsonschema/validation_profile.py``.
- Selection capture: ``SchemaLoader._get_validator`` in
  ``src/check_jsonschema/schema_loader/main.py``.
- Emission and failure marker: ``SchemaChecker`` in
  ``src/check_jsonschema/checker.py``.
- CLI flag and wiring: ``--explain-validation`` in
  ``src/check_jsonschema/cli/main_command.py``; specifier parsing in
  ``src/check_jsonschema/cli/param_types.py``; mode gate in
  ``src/check_jsonschema/cli/parse_result.py``.
- Reference registry: ``make_reference_registry`` in
  ``src/check_jsonschema/schema_loader/resolver.py``.
