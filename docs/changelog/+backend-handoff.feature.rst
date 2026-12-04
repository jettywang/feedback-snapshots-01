Added ``filelock._handoff``, a recoverable handoff that moves one ledger's lock from the legacy
file backend to the SQLite backend: a persisted precheck/candidate/switched state machine with
recorded bases, a journal of every acquire and release on both backends, and a routing lock whose
in-flight legacy holders finish the old way while new requests wait out the candidate phase or
accept a rollback.
