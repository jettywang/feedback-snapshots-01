Add a ``--shared-lock-file`` option to ``pip-compile`` which writes an
additional sanitized copy of the lock file for external review: packages,
hashes and markers match the internal lock file, while index and find-links
URLs are reduced to source labels without credentials or private query
parameters. Error and log messages no longer leak credentials or private
query parameters of index URLs either.
