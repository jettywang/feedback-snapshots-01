# Byproduct retention demo

This demo records and verifies a link for a small local command, with a
retention policy that keeps only allowlisted stdout/stderr lines in the signed
record and in the public console output.

From the repository root, with the project virtualenv active:

```sh
# 1. Create a throwaway key pair (Ed25519, PKCS8/PEM).
openssl genpkey -algorithm ED25519 -out "$TMPDIR/demo-key.pem"
openssl pkey -in "$TMPDIR/demo-key.pem" -pubout -out "$TMPDIR/demo-key.pub"

# 2. Prepare a scratch directory with the demo command and policy.
mkdir -p "$TMPDIR/byproduct-demo" && cd "$TMPDIR/byproduct-demo"
cp <repo>/demo/byproducts/{build_step.py,policy.json,check.py} .

# 3. Record a successful run. The command exits 0.
in-toto-run -n build \
  --signing-key "$TMPDIR/demo-key.pem" \
  --byproduct-policy policy.json \
  --materials build_step.py \
  --products dist \
  -- python3 build_step.py --status 0

# 4. Inspect the signed record: only allowlisted lines, digests, and status.
python3 -m json.tool build.*.link

# 5. Verify the signature.
in-toto-sign -f build.*.link --verify --key "$TMPDIR/demo-key.pub"

# 6. Record a failing run; the CLI exits non-zero but still writes a record.
in-toto-run -n build-failed \
  --signing-key "$TMPDIR/demo-key.pem" \
  --byproduct-policy policy.json \
  --products dist \
  -- python3 build_step.py --status 5

# 7. Compare raw and retained stream digests against the command output.
python3 check.py build.*.link
python3 check.py build-failed.*.link
```

The `raw` digests in the record can be compared with a separately retained
build log using `sha256sum`; the `retained` digests cover exactly the content
that was written to the signed record.
