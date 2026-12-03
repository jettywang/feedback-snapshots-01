Usage
=====

The ``check-jsonschema`` CLI requires that you specify a JSON Schema and a set of
instance files which are validated under that schema.

Typical usage is of the form

.. code-block:: bash

    check-jsonschema --schemafile ./foo-schema.json foo-instance1.json foo-instance2.json

Detailed helptext is always available interactively via

.. code-block:: bash

    check-jsonschema --help

.. list-table:: Basic Options
   :widths: 15 30
   :header-rows: 1

   * - Option
     - Description
   * - ``--schemafile``
     - The path or URL for a file containing a schema to use.
   * - ``-v``, ``--verbose``
     - Request more output.
   * - ``-q``, ``--quiet``
     - Request less output.
   * - ``-o [TEXT|JSON]``, ``--output-format [TEXT|JSON]``
     - Use this option to choose how the output is presented. Either as ``TEXT`` (the
       default) or ``JSON``, as in ``-o JSON``.
   * - ``--color [always|never|auto]``
     - Control colorization of output. ``auto`` (the default) autodetects if
       the output is a terminal. ``always`` and ``never`` enable and disable
       colorization.
   * - ``--traceback-mode [short|full]``
     - By default, when an error is encountered, ``check-jsonschema`` will pretty-print
       the error and exit. Use ``--traceback-mode full`` to request the full traceback
       be printed, for debugging and troubleshooting.
   * - ``--label SOURCE=LABEL``
     - Assign a public, shareable label to an input so that text and JSON reports
       identify it by the label instead of its machine-local path. May be repeated.
       See :ref:`public-input-labels`.
   * - ``--labels-file PATH``
     - Load source-to-label mappings (JSON or YAML) for a reusable label plan.
   * - ``--show-source``
     - Include the real local source path next to public labels in reports, for
       internal troubleshooting. Leave off for logs shared across teams.

.. _public-input-labels:

Public Input Labels and Log Redaction
-------------------------------------

When validation logs are shared across teams, the absolute paths of input files
on a build machine can be published along with the diagnostics. To avoid this,
assign each input a **public label** with ``--label``. Reports (both the text
and JSON reporters, and including parse failures) then use the label as the
input identity, and the real path is never printed.

Each ``--label`` value has the form ``SOURCE=LABEL``:

- ``SOURCE`` is the input path exactly as passed on the command line. Path
  spellings are also matched canonically, so ``./config.json`` and
  ``/path/to/config.json`` can refer to the same file when they resolve to it.
- Use ``-`` as ``SOURCE`` to label a configuration piped in on standard input.
  An unlabeled stdin input keeps the stable identity ``<stdin>`` within the run.
- ``LABEL`` is the public name visible in shared logs. Labels must be unique
  within one check run.

Label bindings are attached to the input source, not to its position in the
argument list. Two files with the same basename but from different approval
objects can therefore receive distinct labels, and reordering the inputs does
not change which diagnostic belongs to which label.

For example, two ``config.json`` files from separate approval objects plus a
piped configuration can be checked in one plan:

.. code-block:: bash

    check-jsonschema \
      --schemafile ./config-schema.json \
      --label /builds/approval-alpha/config.json=approval-alpha-config \
      --label /builds/approval-beta/config.json=approval-beta-config \
      --label -=pipeline-feed-config \
      /builds/approval-alpha/config.json \
      /builds/approval-beta/config.json \
      -

A parse error in the alpha file is reported as
``Failed to parse approval-alpha-config``, while schema errors for the beta
file and the piped configuration are prefixed with their own labels. Rerunning
with the inputs in a different order yields the same label-to-diagnostic
associations.

A reusable per-batch label plan can be supplied with ``--labels-file``. The
file is a JSON or YAML mapping of source to label, or a list of
``{"source": ..., "label": ...}`` entries:

.. code-block:: json

    {
      "/builds/approval-alpha/config.json": "approval-alpha-config",
      "/builds/approval-beta/config.json": "approval-beta-config",
      "-": "pipeline-feed-config"
    }

Internal on-call staff who need the real origin can pass ``--show-source``;
this adds the physical source path (as a ``source`` field in JSON and as a
parenthesized suffix in text) alongside the public label. Logs produced
without ``--show-source`` contain only the approved public labels. A
runnable end-to-end check of this scenario lives at
``scripts/verify_public_labels.py``.

Environment Variables
---------------------

The following environment variables are supported.

.. list-table:: Environment Variables
   :widths: 15 30
   :header-rows: 1

   * - Name
     - Description
   * - ``NO_COLOR``
     - Set ``NO_COLOR=1`` to explicitly turn off colorized output.

Schema Selection Options
------------------------

No matter what usage form is used, a schema must be specified.

There are several options for specifying schemas in different ways, in addition
to ``--schemafile``, but at least one of them must be used.

These options are mutually exclusive, so exactly one must be used.

.. list-table:: Schema Options
   :widths: 15 30
   :header-rows: 1

   * - Option
     - Description
   * - ``--schemafile``
     - The path or URL for a file containing a schema to use.
   * - ``--builtin-schema``
     - The name of a builtin schema from ``check-jsonschema`` to use.
   * - ``--check-metaschema``
     - Validate each instancefile as a JSON Schema, using the relevant metaschema
       defined in ``"$schema"``.

``--builtin-schema`` Choices
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following values are valid and refer to vendored copies schemas from
SchemaStore and other sources:

.. vendored-schema-list-start

- ``vendor.azure-pipelines``
- ``vendor.bamboo-spec``
- ``vendor.bitbucket-pipelines``
- ``vendor.buildkite``
- ``vendor.changie``
- ``vendor.circle-ci``
- ``vendor.citation-file-format``
- ``vendor.cloudbuild``
- ``vendor.codecov``
- ``vendor.compose-spec``
- ``vendor.dependabot``
- ``vendor.drone-ci``
- ``vendor.github-actions``
- ``vendor.github-discussion``
- ``vendor.github-funding``
- ``vendor.github-issue-config``
- ``vendor.github-issue-forms``
- ``vendor.github-workflows``
- ``vendor.gitlab-ci``
- ``vendor.meltano``
- ``vendor.mergify``
- ``vendor.readthedocs``
- ``vendor.renovate``
- ``vendor.snapcraft``
- ``vendor.taskfile``
- ``vendor.travis``
- ``vendor.woodpecker-ci``

.. vendored-schema-list-end

The following values refer to custom schemas:

- ``github-workflows-require-timeout`` -- This schema checks that a GitHub
  workflow explicitly sets ``timeout-minutes`` on all jobs. (The default value
  for this is 6 hours.)

Downloading and Caching
-----------------------

By default, when ``--schemafile`` is used to refer to an ``http://`` or
``https://`` location, the schema is downloaded and cached based on the
schema's Last-Modified time.

Additionally, when ``$ref``\s are looked up during schema resolution, they are
similarly cached.

The following options control caching behaviors.

.. list-table:: Caching Options
   :widths: 15 30
   :header-rows: 1

   * - Option
     - Description
   * - ``--no-cache``
     - Disable caching.

"format" Validation Options
---------------------------

JSON Schema defines a ``"format"`` attribute for string fields but does not require
that any validation for formats be applied.

``check-jsonschema`` supports checking several ``"format"``\s by default. The
following options can be used to control this behavior.

``--disable-formats``
~~~~~~~~~~~~~~~~~~~~~

Disable specified ``"format"`` checks.

Use ``--disable-formats "*"`` to disable all format checking.

Because ``"format"`` checking is not done by all JSON Schema tools, it is
possible that a file may validate under a schema with a different tool, but
fail with ``check-jsonschema`` if ``--disable-formats`` is not set.

This option may be specified multiple times or as a comma-delimited list and
supports the following formats as arguments:

- ``date``
- ``date-time``
- ``duration``
- ``email``
- ``hostname``
- ``idn-email``
- ``idn-hostname``
- ``ipv4``
- ``ipv6``
- ``iri``
- ``iri-reference``
- ``json-pointer``
- ``regex``
- ``relative-json-pointer``
- ``time``
- ``uri``
- ``uri-reference``
- ``uri-template``
- ``uuid``

Example usage:

.. code-block:: bash

    # disables all three of time, date-time, and iri
    --disable-formats time,date-time --disable-formats iri

``--regex-variant``
~~~~~~~~~~~~~~~~~~~

Set a mode for handling of the ``"regex"`` value for ``"format"`` and the mode
for ``"pattern"`` and ``"patternProperties"`` interpretation.
The modes are as follows:

.. list-table:: Regex Options
   :widths: 15 30
   :header-rows: 1

   * - mode
     - description
   * - default
     - Use ECMAScript regex syntax.
   * - nonunicode
     - Use ECMAScript regex syntax, but without unicode escapes enabled.
   * - python
     - Use Python regex syntax.

Other Options
--------------

``--default-filetype``
~~~~~~~~~~~~~~~~~~~~~~

The default filetype to assume on instance files when they are detected neither
as JSON nor as YAML.

For example, pass ``--default-filetype yaml`` to instruct that files which have
no extension should be treated as YAML.

By default, this is not set and files without a detected type of JSON or YAML
will fail.

``--force-filetype``
~~~~~~~~~~~~~~~~~~~~~~

Set a filetype to use for instance files instead of detecting types.

For example, ``--force-filetype json5`` will use the JSON5 parser, even on
files ending in ``.json``.

``--data-transform``
~~~~~~~~~~~~~~~~~~~~

``--data-transform`` applies a transformation to instancefiles before they are
checked. The following transforms are supported:

- ``azure-pipelines``:
    "Unpack" compile-time expressions for Azure Pipelines files, skipping them
    for the purposes of validation. This transformation is based on Microsoft's
    language-server for VSCode and how it handles expressions

- ``gitlab-ci``:
    Handle ``!reference`` tags in YAML data for gitlab-ci files. This transform
    has no effect if the data is not being loaded from YAML, and it does not
    interpret ``!reference`` usages -- it only expands them to lists of strings
    to pass schema validation

``--fill-defaults``
~~~~~~~~~~~~~~~~~~~

JSON Schema specifies the ``"default"`` keyword as potentially meaningful for
consumers of schemas, but not for validators. Therefore, the default behavior
for ``check-jsonschema`` is to ignore ``"default"``.

``--fill-defaults`` changes this behavior, filling in ``"default"`` values
whenever they are encountered prior to validation.

.. warning::

    There are many schemas which make the meaning of ``"default"`` unclear.
    In particular, the behavior of ``check-jsonschema`` is undefined when multiple
    defaults are specified via ``anyOf``, ``oneOf``, or other forms of polymorphism.

``--base-uri``
~~~~~~~~~~~~~~

``check-jsonschema`` defaults to using the ``"$id"`` of the schema as the base
URI for ``$ref`` resolution, falling back to the retrieval URI if ``"$id"`` is
not set.

``--base-uri`` overrides this behavior, setting a custom base URI for ``$ref``
resolution.

``--validator-class``
~~~~~~~~~~~~~~~~~~~~~

``check-jsonschema`` allows users to pass a custom validator class which
implements the ``jsonschema.protocols.Validator`` protocol.

The format used for this argument is ``<module>:<class>``. For example, to
explicitly use the ``jsonschema`` validator for Draft7, use
``--validator-class 'jsonschema.validators:Draft7Validator'``.

The module containing the validator class must be importable from within the
``check-jsonschema`` runtime context.

.. note::

    ``check-jsonschema`` will treat the validator class similarly to the
    ``jsonschema`` library builtin validators. This includes using documented
    extension points like passing a format checker or the behavior enabled with
    ``--fill-defaults``. Users of this feature are recommended to build their
    validators using ``jsonschema``'s documented interfaces (e.g.
    ``jsonschema.validators.extend``) to ensure that their validators are
    compatible.
