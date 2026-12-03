# Verifying

## Generic identities

This is the most common verification done with `sigstore`, and therefore
the one you probably want: you can use it to verify that a signature was
produced by a particular identity (like `hamilcar@example.com`), as attested
to by a particular OIDC provider (like `https://github.com/login/oauth`).

```console
$ sigstore verify identity --cert-identity <IDENTITY> --cert-oidc-issuer <URL> FILE_OR_DIGEST
```

The following command will verify that the bundle `tests/assets/bundle.txt.sigstore` was signed by `a@tny.town` using
the staging infrastructure of `sigstore`.

```console
$ sigstore --staging verify identity --cert-identity "a@tny.town" --cert-oidc-issuer "https://github.com/login/oauth" test/assets/bundle.txt
```

## Verifying from GitHub Actions

If your signatures are coming from GitHub Actions (e.g., a workflow that uses its [ambient credentials](./signing.md#signing-with-ambient-credentials)),
then you can use the `sigstore verify github` subcommand to verify
claims more precisely than `sigstore verify identity` allows.

`sigstore verify github` can be used to verify claims specific to signatures coming from GitHub
Actions. `sigstore-python` signs releases via GitHub Actions, so the examples below are working
examples of how you can verify a given `sigstore-python` release.

When using `sigstore verify github`, you must pass `--cert-identity` or `--repository`, or both.
Unlike `sigstore verify identity`, `--cert-oidc-issuer` is **not** required (since it's
inferred to be GitHub Actions).

Verifying with `--cert-identity`:

```console
$ sigstore verify github sigstore-0.10.0-py3-none-any.whl \
    --bundle sigstore-0.10.0-py3-none-any.whl.bundle \
    --cert-identity https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v0.10.0
```

Verifying with `--repository`:

```console
$ sigstore verify github sigstore-0.10.0-py3-none-any.whl \
    --bundle sigstore-0.10.0-py3-none-any.whl.bundle \
    --repository sigstore/sigstore-python
```

Additional GitHub Actions specific claims can be verified like so:

```console
$ sigstore verify github sigstore-0.10.0-py3-none-any.whl \
    --bundle sigstore-0.10.0-py3-none-any.whl.bundle \
    --cert-identity https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v0.10.0 \
    --trigger release \
    --sha 66581529803929c3ccc45334632ccd90f06e0de4 \
    --name Release \
    --repository sigstore/sigstore-python \
    --ref refs/tags/v0.10.0
```

## Verifying against a bundle

By default, `sigstore verify identity` will attempt to find a `<filename>.sigstore.json`
or `<filename>.sigstore` in the same directory as the file being verified:

```console
# looks for foo.txt.sigstore.json
$ sigstore verify identity foo.txt \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth'
```

Multiple files can be verified at once:

```console
# looks for {foo,bar}.txt.sigstore.json
$ python -m sigstore verify identity foo.txt bar.txt \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth'
```

## Verifying a digest instead of a file

`sigstore-python` supports verifying digests directly, without requiring the artifact to be
present. The digest should be prefixed with the `sha256:` string:

```console
$ sigstore verify identity sha256:ce8ab2822671752e201ea1e19e8c85e73d497e1c315bfd9c25f380b7625d1691 \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth'
    --bundle 'foo.txt.sigstore.json'
```

## Python API: content coverage in verification evidence

A verification call over bytes, a stream, or a digest produces different
evidence. `VerificationEvidence` records both the admission conclusion and,
independently, whether artifact content was actually read:

```python
from sigstore.verify import Verifier
from sigstore.verify.policy import Identity

verifier = Verifier.production()
policy = Identity(identity="a@tny.town", issuer="https://github.com/login/oauth")

# Read a stream. If the read fails partway, the returned evidence is
# INDETERMINATE and no signature verification is attempted.
with open("artifact.bin", "rb") as io:
    evidence = verifier.verify_artifact_stream(io, bundle, policy)
    assert evidence.decision is AdmissionDecision.FULL_ARTIFACT
    assert evidence.full_artifact_verified  # read started at byte zero

# A digest declared by another registered verification component. This
# verifies the signature over that digest but never claims the artifact's
# bytes were read.
evidence = verifier.verify_artifact_digest("sha256:...", bundle, policy)
assert evidence.decision is AdmissionDecision.DECLARED_DIGEST
assert evidence.content_read.status is ContentReadStatus.NOT_ATTEMPTED
```

The three possible decisions are deliberately distinct:

- `AdmissionDecision.FULL_ARTIFACT`: every byte was read and the signature
  verified over the digest of those bytes.
- `AdmissionDecision.DECLARED_DIGEST`: the signature verified over a digest
  supplied by the caller. `evidence.digest.declared_scope` records what the
  supplier claimed; `evidence.content_read` records that nothing was read.
- `AdmissionDecision.INDETERMINATE`: content could not be read completely.
  `evidence.content_read` records how far the read progressed and why it
  stopped, and no signature verification was attempted.

`VerificationEvidence.binding` binds the signature, subject digest, trusted
root and content scope to that single call. Evidence is never cached or
reused between calls.
