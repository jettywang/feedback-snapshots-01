Add CI-usable per-group update admission to ``pipenv update``. New opt-in
flags (``--admission-plan``, ``--admit-group``, ``--admission-file``,
``--target-env``, ``--require-admission``) resolve the complete candidate
lock, classify each group as requested / substantively impacted /
cosmetic-only (ordering or equivalent marker representation), and annotate
marker-gated indirect changes with the target deployment they affect.
Before every substantively changed group is approved, ``Pipfile.lock``
writes and install/sync calls are suppressed and the command exits with
code 3; approved runs commit the solver candidate and sync normally.
Approval documents may bind the candidate digest. Existing ``pipenv update``
usage without admission flags is unchanged.
