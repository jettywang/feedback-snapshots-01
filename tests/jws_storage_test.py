"""Generative regression for re-saving JOSE (JWS) records in new containers.

The new storage middleware is allowed to change only the *outer*
representation of a signed JWS: the container it is kept in and the order
of the container's top-level fields. Everything the signature covers (the
exact protected-header bytes, the payload bytes and the signature bytes)
must survive untouched, so every transformed record still verifies against
the same public key and the same signing-input bytes.

All samples are generated from a fixed seed over small payloads and the
repository's test keys, so the corpus is fully deterministic and needs no
network access. Payloads and protected headers are byte-identical on every
run; the PS256 (RSA-PSS) signature itself carries a randomized salt, so its
signature bytes vary run to run even though it always verifies against the
same public key and signing input.
"""

import json
import random
import sys
from dataclasses import dataclass
from typing import Callable, Dict, List, Tuple

import pytest
import test_util

from josepy import b64, jwa, jwk
from josepy.jws import JWS

# Small, fixed test keys (no network, no generated key material).
RSA_KEY = jwk.JWKRSA.load(test_util.load_vector("rsa512_key.pem"))
EC_KEY = jwk.JWKEC(key=test_util.load_ec_private_key("ec_p256_key.pem"))

# Deterministic corpus: fixed seed, small payloads and a compact key/alg grid.
SEED = 20261127
SAMPLE_COUNT = 4
MAX_PAYLOAD = 24

# A protected header always carries "alg" (required for compact form); "jwk"
# is sometimes protected too, exercising both the mixed and fully protected
# header shapes that the middleware must preserve.
@dataclass(frozen=True)
class Sample:
    """One deterministically generated, freshly signed JWS record."""

    label: str
    obj: JWS
    public_key: jwk.JWK


def _build_samples() -> List[Sample]:
    rng = random.Random(SEED)
    grid = (
        (RSA_KEY, jwa.RS256),
        (RSA_KEY, jwa.PS256),
        (EC_KEY, jwa.ES256),
    )
    samples: List[Sample] = []
    for index in range(SAMPLE_COUNT):
        key, alg = grid[index % len(grid)]
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(0, MAX_PAYLOAD + 1)))
        protect = frozenset(["alg", "jwk"]) if index % 2 == 0 else frozenset(["alg"])
        obj = JWS.sign(payload=payload, key=key, alg=alg, protect=protect)
        samples.append(
            Sample(
                label=f"{alg.name}-p{index}-{len(payload)}B",
                obj=obj,
                public_key=key.public_key(),
            )
        )
    return samples


SAMPLES = _build_samples()

# Wire representations a storage container may use.
COMPACT = "compact"
FLAT_JSON = "flat-json"
GENERAL_JSON = "general-json"

# Named, byte-preserving outer transforms the middleware is allowed to apply.
ContainerBytes = Tuple[str, bytes]
Transform = Callable[[JWS], ContainerBytes]


def _as_compact(obj: JWS) -> ContainerBytes:
    return COMPACT, obj.to_compact()


def _as_flat_json(obj: JWS) -> ContainerBytes:
    return FLAT_JSON, obj.json_dumps().encode("utf-8")


def _as_general_json(obj: JWS) -> ContainerBytes:
    jobj = obj.to_partial_json(flat=False)
    raw = json.dumps(jobj, default=JWS.json_dump_default).encode("utf-8")
    return GENERAL_JSON, raw


def _reordered(obj: JWS) -> ContainerBytes:
    # Same flat JSON container, top-level fields emitted in reverse order.
    jobj = obj.to_partial_json(flat=True)
    reordered = {name: jobj[name] for name in reversed(list(jobj))}
    return FLAT_JSON, json.dumps(reordered, default=JWS.json_dump_default).encode("utf-8")


TRANSFORMS: Dict[str, Transform] = {
    "compact": _as_compact,
    "flat-json": _as_flat_json,
    "general-json": _as_general_json,
    "flat-json-reordered-fields": _reordered,
}

# Shortest conversion crosswalk: a spanning tree over the representations
# (compact, flat, general) plus the one allowed field-order permutation.
# Each edge is (source representation, transform name, target representation).
CROSSWALK: Tuple[Tuple[str, str, str], ...] = (
    (COMPACT, "flat-json", FLAT_JSON),
    (FLAT_JSON, "general-json", GENERAL_JSON),
    (GENERAL_JSON, "compact", COMPACT),
    (FLAT_JSON, "flat-json-reordered-fields", FLAT_JSON),
)


def _load_container(container: ContainerBytes) -> JWS:
    kind, raw = container
    if kind == COMPACT:
        return JWS.from_compact(raw)
    return JWS.json_loads(raw.decode("utf-8"))


@dataclass(frozen=True)
class SignedTriple:
    """The exact bytes the JWS signature is computed over."""

    protected: str
    payload: bytes
    signature: bytes


def _signed_triple(obj: JWS) -> SignedTriple:
    sig = obj.signature
    return SignedTriple(
        protected=sig.protected, payload=obj.payload, signature=sig.signature
    )


def _assert_preserves(record: JWS, original: JWS, public_key: jwk.JWK) -> None:
    # Same signed bytes, regardless of the outer container or field order.
    assert _signed_triple(record) == _signed_triple(original)
    # The same public key verifies the unchanged signing input.
    assert record.verify(public_key) is True


@pytest.mark.parametrize("sample", SAMPLES, ids=[sample.label for sample in SAMPLES])
@pytest.mark.parametrize("transform_name", list(TRANSFORMS), ids=list(TRANSFORMS))
def test_allowed_transforms_keep_signed_bytes(sample: Sample, transform_name: str) -> None:
    container = TRANSFORMS[transform_name](sample.obj)
    record = _load_container(container)
    _assert_preserves(record, sample.obj, sample.public_key)


@pytest.mark.parametrize("sample", SAMPLES, ids=[sample.label for sample in SAMPLES])
@pytest.mark.parametrize("source,transform_name,target", CROSSWALK)
def test_crosswalk_roundtrip(
    sample: Sample, source: str, transform_name: str, target: str
) -> None:
    # Each crosswalk edge names the representation it leaves (source) and the
    # one it reaches (target); the reordered-fields edge stays in the same
    # container, the others move between distinct containers.
    same_container = transform_name.endswith("reordered-fields")
    assert (source == target) is same_container
    outbound = TRANSFORMS[transform_name](sample.obj)
    assert outbound[0] == target
    reloaded = _load_container(outbound)
    _assert_preserves(reloaded, sample.obj, sample.public_key)
    assert _load_container(_as_flat_json(reloaded)).verify(sample.public_key) is True


def _reencode_signed_content(container: ContainerBytes) -> ContainerBytes:
    """Test double standing in for a misbehaving new middleware.

    Instead of carrying the signed bytes verbatim, it re-encodes the
    signature-covered members (protected header and payload). The values are
    semantically equal but no longer byte-identical, so the original signing
    input -- and therefore the original verification basis -- is lost.
    """
    kind, raw = container
    if kind != FLAT_JSON:
        raise AssertionError("double is wired only into the flat JSON container")

    jobj = json.loads(raw.decode("utf-8"))
    protected_obj = json.loads(b64.b64decode(jobj["protected"]))
    # Compact separators differ from josepy's default (", " / ": "), so the
    # re-encoded protected header is semantically equal but byte-distinct.
    jobj["protected"] = b64.b64encode(
        json.dumps(protected_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    jobj["payload"] = b64.b64encode(b64.b64decode(jobj["payload"])).decode("ascii")
    return FLAT_JSON, json.dumps(jobj).encode("utf-8")


@dataclass(frozen=True)
class PipelineStep:
    """One named save/load hop in the new middleware pipeline."""

    name: str
    apply: Callable[[ContainerBytes], ContainerBytes]


def _identity(raw: ContainerBytes) -> ContainerBytes:
    return raw


def _reparse_json(raw: ContainerBytes) -> ContainerBytes:
    # A persistence round-trip that only re-emits the outer container: it
    # parses the flat JSON object and dumps it again without touching any of
    # the base64 strings the signature is computed over.
    kind, data = raw
    return kind, json.dumps(json.loads(data.decode("utf-8"))).encode("utf-8")


def _reload(raw: ContainerBytes) -> ContainerBytes:
    # Reload and re-serialize; byte-preserving because josepy keeps the
    # protected header and signature as opaque strings.
    return _as_flat_json(_load_container(raw))


# An ordered middleware pipeline. Every hop must carry the signature-covered
# bytes verbatim; the persist hop is the one the re-encoding double replaces.
HEALTHY_PIPELINE: Tuple[PipelineStep, ...] = (
    PipelineStep("encode-flat-json", _identity),
    PipelineStep("persist-container", _reparse_json),
    PipelineStep("reload-container", _reload),
)
FAULTY_STEP = "persist-container"


def _run_pipeline(
    sample: Sample,
    steps: Tuple[PipelineStep, ...],
    persist: Callable[[ContainerBytes], ContainerBytes],
) -> None:
    current = _as_flat_json(sample.obj)
    for step in steps:
        action = persist if step.name == FAULTY_STEP else step.apply
        current = action(current)
        record = _load_container(current)
        keeps_basis = _signed_triple(record) == _signed_triple(sample.obj)
        verifies = record.verify(sample.public_key)
        # The step name is embedded so a failure pinpoints the offending hop.
        assert verifies is keeps_basis, f"{step.name}: verification diverged from signed bytes"
        assert keeps_basis is True, f"{step.name}: re-encoded signature-covered content"


@pytest.mark.parametrize("sample", SAMPLES, ids=[sample.label for sample in SAMPLES])
def test_healthy_pipeline_preserves_basis(sample: Sample) -> None:
    _run_pipeline(sample, HEALTHY_PIPELINE, _identity)


@pytest.mark.parametrize("sample", SAMPLES, ids=[sample.label for sample in SAMPLES])
def test_reencoding_double_is_flagged_at_faulty_step(sample: Sample) -> None:
    # Hops before the persist step keep verifying; the double's hop is the
    # first that fails, and the assertion message names exactly that step.
    with pytest.raises(AssertionError) as excinfo:
        _run_pipeline(sample, HEALTHY_PIPELINE, _reencode_signed_content)
    assert FAULTY_STEP in str(excinfo.value)


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
