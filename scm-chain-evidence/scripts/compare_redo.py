import hashlib
import json
import tarfile
from pathlib import Path

EVID = Path(__file__).resolve().parents[1]
PKGS = {
    "alpha": ("alpha_chain_demo", "a6ecf98bdeaeaecb8930b9687cc258ae4b0d55ec9b084bb317d26f319f183988",
              "7bca23191a37101b3b1865ad535dd1b4dede196984d8dec62410d0d00c460c10"),
    "beta": ("beta_chain_demo", "bab3c9a14968b22f0f0bbb2eb2f7b8d1790e483a1c7617ab34b17b5faca9b068",
             "808b85b72349cd560a040957ccd057d60b5b8288265193fd6f6296c22c640749"),
}

def member_hashes(tar_path):
    out = {}
    with tarfile.open(tar_path, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            data = tf.extractfile(m).read()
            out[m.name] = hashlib.sha256(data).hexdigest()
    return out

report = {}
for pkg, (distname, common_sha, blob_sha) in PKGS.items():
    orig = EVID / "dist" / pkg / f"{distname}-1.0.0.tar.gz"
    redo = EVID / "rebuild-dist" / pkg / f"{distname}-1.0.0.tar.gz"
    oh = member_hashes(orig)
    rh = member_hashes(redo)
    only_orig = sorted(set(oh) - set(rh))
    only_redo = sorted(set(rh) - set(oh))
    same, diff = [], []
    for name in sorted(set(oh) & set(rh)):
        (same if oh[name] == rh[name] else diff).append({"member": name, "orig": oh[name], "redo": rh[name]})
    prefix = f"{distname}-1.0.0/"
    key_files = {
        "common.py": f"{prefix}src/{distname.replace('_chain_demo','_chain')}/common.py",
    }
    # locate common member generically
    common_members = [n for n in oh if n.endswith("/common.py")]
    blob_members = [n for n in oh if n.endswith(("alpha_blob.bin", "beta_blob.bin"))]
    report[pkg] = {
        "orig_tar": str(orig), "redo_tar": str(redo),
        "orig_file_members": len(oh), "redo_file_members": len(rh),
        "only_in_original": only_orig, "only_in_rebuild": only_redo,
        "byte_identical_members": len(same),
        "byte_different_members": diff,
        "common_py_member": common_members,
        "common_py_orig_sha": oh.get(common_members[0]) if common_members else None,
        "common_py_git_blob_sha": common_sha,
        "common_py_matches_git": bool(common_members and oh[common_members[0]] == common_sha),
        "blob_member": blob_members,
        "blob_orig_sha": oh.get(blob_members[0]) if blob_members else None,
        "blob_git_sha": blob_sha,
        "blob_matches_git": bool(blob_members and oh[blob_members[0]] == blob_sha),
        "redo_common_matches_orig": bool(common_members and rh.get(common_members[0]) == oh.get(common_members[0])),
    }

out = EVID / "results" / "06-redo-comparison.json"
out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
for pkg, r in report.items():
    print(f"===== {pkg} =====")
    print(f"  members orig={r['orig_file_members']} redo={r['redo_file_members']}")
    print(f"  only_in_original={r['only_in_original']}")
    print(f"  only_in_rebuild ={r['only_in_rebuild']}")
    print(f"  byte-identical common members: {r['byte_identical_members']}; different: {len(r['byte_different_members'])}")
    for d in r["byte_different_members"]:
        print(f"    DIFF {d['member']}")
        print(f"        orig={d['orig'][:16]} redo={d['redo'][:16]}")
    print(f"  common.py {r['common_py_member']}")
    print(f"    tar={r['common_py_orig_sha']}")
    print(f"    git={r['common_py_git_blob_sha']} match={r['common_py_matches_git']}")
    print(f"    redo==orig: {r['redo_common_matches_orig']}")
    print(f"  blob match git: {r['blob_matches_git']}")
