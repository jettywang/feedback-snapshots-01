Carry internal-artifact approvals through the ``Pipfile.lock`` → ``pylock.toml``
migration. ``pipenv pylock --generate --approve <name>`` records each approval as
the bound index identity plus artifact hashes under ``tool.pipenv.approvals``.
On reload, approvals with an explicit source and matching hashes are retained,
historical entries that only carry a version and hashes are flagged for manual
confirmation, and entries whose index or hashes disagree are reported as source
mismatches. The sync entrypoint refuses to install any entry that is pending or
mismatched.
