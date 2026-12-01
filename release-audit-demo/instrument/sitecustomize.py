import builtins, traceback
_real_print = builtins.print
def _tag(*a, **k):
    _real_print("[INSTRUMENT]", *a, **k)
try:
    import piptools.scripts.compile as cc
    _orig = cc.LocalRequirementsRepository
    class _Tagged(_orig):
        def __init__(self, *a, **k):
            _tag("LocalRequirementsRepository ACTIVATED with", len(a[0]) if a else 0, "existing pins")
            super().__init__(*a, **k)
    cc.LocalRequirementsRepository = _Tagged
    _tag("instrumentation installed")
except Exception as e:
    _tag("install failed", e)
