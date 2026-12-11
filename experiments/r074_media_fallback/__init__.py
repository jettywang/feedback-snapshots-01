"""R074: in-process recovery and fallback for a faltering media candidate.

This package reproduces the on-site incident described by
``feedback-20261210-system-storage-400-R074`` on top of the Falcon ASGI
stack and implements the repaired behaviour:

* one path (``/reports/{report_id}``) serves either a structured JSON summary
  or a continuous byte download, selected by the client request;
* the download generator has a proven ``legacy`` generation and a replaceable
  ``candidate`` (v2) generation selected by an in-process operator gate;
* the advertised ``Content-Type`` is pinned to the exact candidate that
  produces the bytes of that response (type/bytes/request stay consistent);
* a failing candidate triggers in-process circuit opening and fallback to the
  legacy generator, both for the request that observes the failure and for
  later requests;
* a candidate that fails after headers/partial bytes never produces a clean
  completion marker (no fake full delivery);
* download conversion tasks are tied to their ASGI connection and are
  cancelled and settled promptly when a client disconnects.

The black-box acceptance runner is :mod:`check_r074`
(``python -m experiments.r074_media_fallback.check_r074`` from the repository
root, or ``python check_r074.py`` from this directory).
"""

from .r074_pipeline import CANDIDATE_GENERATION
from .r074_pipeline import CandidateFailure
from .r074_pipeline import CandidateGate
from .r074_pipeline import corpus_payload
from .r074_pipeline import DownloadStream
from .r074_pipeline import expected_payload
from .r074_pipeline import LEGACY_GENERATION
from .r074_pipeline import LEGACY_TAG
from .r074_pipeline import LegacyCandidate
from .r074_pipeline import MEDIA_DOWNLOAD_LEGACY
from .r074_pipeline import MEDIA_DOWNLOAD_V2
from .r074_pipeline import MEDIA_SUMMARY
from .r074_pipeline import NewCandidate
from .r074_pipeline import SiteState
from .r074_pipeline import StreamProfile
from .r074_pipeline import V2_TAG
from .r074_site import build_app
from .r074_site import main

__all__ = [
    'CandidateFailure',
    'CandidateGate',
    'CANDIDATE_GENERATION',
    'DownloadStream',
    'LEGACY_GENERATION',
    'LEGACY_TAG',
    'MEDIA_DOWNLOAD_LEGACY',
    'MEDIA_DOWNLOAD_V2',
    'MEDIA_SUMMARY',
    'LegacyCandidate',
    'NewCandidate',
    'SiteState',
    'StreamProfile',
    'V2_TAG',
    'build_app',
    'corpus_payload',
    'expected_payload',
    'main',
]
