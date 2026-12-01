Keep authenticated package-index credentials inside the ``pipenv scan``
process (argv, temporary requirements file, and scanner result) while
reducing every public command line, error, and summary to the configured
index names, so shared CI output cannot leak index usernames, passwords, or
API keys.
