# Version-file delivery scenario record

- Result: **PASS** (21/21 assertions passed)
- Scenario root (fixture + per-round logs): `/tmp/claude-501/vf-version-file-delivery/20261207-022311`
- Build interpreter: `/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58596/workspace/.venv/bin/python`
- Generated at: 2026-12-07 02:23:13

## Round timeline

| Round | Config entry | Target / tag | Build | Source `src/.../_version.py` after | Artifact version(s) | Ledger delivery |
|---|---|---|---|---|---|---|
| `r1-legacy-write-to` | `write_to` | wheel / v0.9.0 | ok | 0.9.0 `efe61615bb6b` | demo_delivery_pkg-0.9.0-py3-none-any.whl:demo_delivery/_version.py=0.9.0 | inference/write_to=written; build_py/write_to=delivered->wheel |
| `r2-version-file-wheel` | `version_file` | wheel / v1.0.0 | ok | 1.0.0 `f0306ba8eb76` | demo_delivery_pkg-1.0.0-py3-none-any.whl:demo_delivery/_version.py=1.0.0 | inference/version_file=written; build_py/version_file=delivered->wheel |
| `r3-editable-strict` | `version_file` | editable strict / v1.1.0 | ok | 1.1.0 `09d874b98828` | aux:__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/_version.py=1.1.0 | inference/version_file=written; build_py/version_file=delivered->editable-aux |
| `r3b-editable-compat` | `version_file` | editable compat / v1.1.0 | ok | 1.1.0 `09d874b98828` | — | inference/version_file=written; build_py/version_file=written |
| `r4-failed-after-staging` | `version_file` | wheel (injected failure) / v1.2.0 | FAILED(rc=2) | 1.1.0 `09d874b98828` | — | build_py/version_file=written |

## Editable import verification

- `r3-strict`: ok=True version=`1.1.0` file=`/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/_version.py`
- `r3b-compat`: ok=True version=`1.1.0` file=`/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py`

## Three-way provenance classification

### Packaged into artifacts

| Round | Kind | Artifact | Member / location | Version | SHA-256 |
|---|---|---|---|---|---|
| r1-legacy-write-to | wheel | `/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/dist-r1/demo_delivery_pkg-0.9.0-py3-none-any.whl` | `demo_delivery/_version.py` | 0.9.0 | `efe61615bb6b7855` |
| r2-version-file-wheel | wheel | `/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/dist-r2/demo_delivery_pkg-1.0.0-py3-none-any.whl` | `demo_delivery/_version.py` | 1.0.0 | `f0306ba8eb7667de` |
| r3-editable-strict | editable-aux | `/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/__editable__.demo_delivery_pkg-1.1.0-py3-none-any` | `__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/_version.py` | 1.1.0 | `09d874b98828bbff` |

### Written to a build temp dir but never packaged

- `r4-failed-after-staging` build-lib staging (temp build directory): `/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/lib/demo_delivery/_version.py` version=1.2.0 sha=`5b7c70a7f9328c35` ledger={'record_id': 'vf-0001', 'status': 'written', 'delivery': None, 'artifact_member': None, 'resolved_path': '/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/lib/demo_delivery/_version.py', 'version': '1.2.0'}

### Still only a previous product on disk (source residue)

- source tree: `/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py` version=1.1.0 sha=`09d874b98828bbff` — Last written by the successful r3 editable inference; r4 used SETUPTOOLS_SCM_WRITE_TO_SOURCE=0 and did not touch it.

## Acceptance assertions

- **[PASS]** r1 legacy write_to build succeeds
    - detail: `rc=0, wheels=['/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/dist-r1/demo_delivery_pkg-0.9.0-py3-none-any.whl']`
- **[PASS]** r1 wheel ships demo_delivery/_version.py with 0.9.0
    - detail: `[["demo_delivery/_version.py", "0.9.0"]]`
- **[PASS]** r1 legacy write_to wrote the source-tree file with 0.9.0
    - detail: `{'path': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'relative': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'exists': True, 'version': '0.9.0', 'sha256': 'efe61615bb6b78551aad3c6f6759ccfe53af505c8efda64c630e690a9bcff170', 'bytes': 528, 'relative_to_proj': 'src/demo_delivery/_version.py'}`
- **[PASS]** r1 ledger records inference write_to source-tree record
    - detail: `{'record_id': 'vf-0001', 'status': 'written', 'delivery': None, 'artifact_member': None, 'resolved_path': '/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'version': '0.9.0'}`
- **[PASS]** r2 version_file wheel build succeeds
    - detail: `rc=0`
- **[PASS]** r2 wheel strips src/ prefix and ships 1.0.0 at package path
    - detail: `[["demo_delivery/_version.py", "1.0.0"]]`
- **[PASS]** r2 source-tree file migrated to version_file content 1.0.0
    - detail: `{'path': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'relative': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'exists': True, 'version': '1.0.0', 'sha256': 'f0306ba8eb7667debf99f7d31f0050eea3553ecc496e49ce5d04d39c373f2876', 'bytes': 528, 'relative_to_proj': 'src/demo_delivery/_version.py'}`
- **[PASS]** r2 ledger separates inference(source) from build_py(staging)
    - detail: `inference={'record_id': 'vf-0001', 'status': 'written', 'delivery': None, 'artifact_member': None, 'resolved_path': '/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'version': '1.0.0'} build_py={'record_id': 'vf-0002', 'status': 'delivered', 'delivery': 'wheel', 'artifact_member': 'demo_delivery/_version.py', 'resolved_path': '/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/lib/demo_delivery/_version.py', 'version'`
- **[PASS]** r3 strict editable build succeeds
    - detail: `rc=0, wheels=['/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/dist-r3/demo_delivery_pkg-1.1.0-0.editable-py3-none-any.whl']`
- **[PASS]** r3 strict editable aux tree carries _version.py 1.1.0
    - detail: `[["build/__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/_version.py", "1.1.0"]]`
- **[PASS]** r3 ledger marks build_py record delivered into editable aux
    - detail: `{'record_id': 'vf-0002', 'status': 'delivered', 'delivery': 'editable-aux', 'artifact_member': '__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/_version.py', 'resolved_path': '/private/tmp/claude-501/tmpc4_2f0ok.build-lib/demo_delivery/_version.py', 'version': '1.1.0'}`
- **[PASS]** r3 clean-venv editable import reports 1.1.0 from __editable__ aux
    - detail: `{"version": "1.1.0", "version_file": "/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/_version.py", "spec_origin": "/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/__editable__.demo_delivery_pkg-1.1.0-py3-none-any/demo_delivery/__init__.py", "sys_path_0": ""}`
- **[PASS]** r3b compat editable build succeeds and pth points at src
    - detail: `rc=0`
- **[PASS]** r3b compat editable .pth references the src layout directory
    - detail: `/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src`
- **[PASS]** r3b clean-venv compat import reads source-tree _version.py 1.1.0
    - detail: `{"version": "1.1.0", "version_file": "/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py", "spec_origin": "/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/__init__.py", "sys_path_0": ""}`
- **[PASS]** r4 build fails normally with the injected post-write error
    - detail: `rc=2, marker=True, wheels=[]`
- **[PASS]** r4 staged _version.py 1.2.0 exists in the build temp directory
    - detail: `{'path': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/lib/demo_delivery/_version.py', 'relative': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/lib/demo_delivery/_version.py', 'exists': True, 'version': '1.2.0', 'sha256': '5b7c70a7f9328c35f7a2c7af0a113796100fe60c00c248c7af3ddd9cee735c64', 'bytes': 528, 'relative_to_proj': 'build/lib/demo_delivery/_version.py'}`
- **[PASS]** r4 ledger records the staged write as written (never delivered)
    - detail: `{'record_id': 'vf-0001', 'status': 'written', 'delivery': None, 'artifact_member': None, 'resolved_path': '/private/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/build/lib/demo_delivery/_version.py', 'version': '1.2.0'}`
- **[PASS]** r4 ledger has no inference source-write records (WRITE_TO_SOURCE=0)
    - detail: `[["build_py", "version_file"]]`
- **[PASS]** r4 source tree still holds the previous r3 1.1.0 artifact
    - detail: `r4={'path': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'relative': '/tmp/claude-501/vf-version-file-delivery/20261207-022311/proj/src/demo_delivery/_version.py', 'exists': True, 'version': '1.1.0', 'sha256': '09d874b98828bbffc27e96092e0d0f70b124b81e90f350a13511a1ef615e5a1b', 'bytes': 528, 'relative_to_proj': 'src/demo_delivery/_version.py'} r3_sha=09d874b98828bbffc27e96092e0d0f70b124b81e90f350a13511a1ef615e5a1b`
- **[PASS]** classification has packaged / written-not-packaged / stale buckets
    - detail: `{"packaged": 3, "written_not_packaged": 1, "stale_previous": 1}`

## Reproduce

```sh
/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58596/workspace/.venv/bin/python /Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58596/workspace/verification/version_file_delivery/run_scenario.py
```
