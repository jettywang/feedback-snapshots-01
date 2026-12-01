from __future__ import annotations
import base64, csv, hashlib, sys
from pathlib import Path
import zipfile

SP = Path(sys.argv[1]); OUT = Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)

def _line(path: str, data: bytes) -> str:
    h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{path},sha256={h},{len(data)}"

def build(pkg: str):
    di = next(SP.glob(f"{pkg}-*.dist-info"))
    name_ver = di.name[: -len(".dist-info")]
    roots = set()
    with open(di / "RECORD", newline="") as fh:
        for row in csv.reader(fh):
            top = row[0].split("/")[0]
            if (
                top.endswith(".dist-info")
                or top.endswith(".py")
                or ".dist-info" in top
                or top in {"..", "."}
                or "/" in top
                or top.startswith(".")
            ):
                continue
            roots.add(top)
    members: dict[str, bytes] = {}
    for root in sorted(roots):
        base = SP / root
        files = [base] if base.is_file() else [
            fp for fp in base.rglob("*") if fp.is_file() and "__pycache__" not in fp.parts
        ]
        for fp in files:
            arc = fp.relative_to(SP).as_posix()
            if ".dist-info/" in arc:
                continue
            members[arc] = fp.read_bytes()
    dist = f"{name_ver}.dist-info"
    # Preserve every original dist-info metadata file (entry_points.txt, licenses, ...),
    # but regenerate METADATA/WHEEL/RECORD ourselves.
    for fp in di.iterdir():
        if fp.is_file() and fp.name not in {"METADATA", "WHEEL", "RECORD"}:
            members[f"{dist}/{fp.name}"] = fp.read_bytes()
    members[f"{dist}/METADATA"] = (di / "METADATA").read_bytes()
    members[f"{dist}/WHEEL"] = (
        b"Wheel-Version: 1.0\nGenerator: audit-local\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n"
    )
    tops = [r for r in roots if not r.endswith(".py")]
    members[f"{dist}/top_level.txt"] = ("\n".join(tops) + "\n").encode()
    rows = [_line(p, d) for p, d in sorted(members.items())]
    rows.append(f"{dist}/RECORD,,")
    members[f"{dist}/RECORD"] = ("\n".join(rows) + "\n").encode()
    with zipfile.ZipFile(OUT / f"{name_ver}-py3-none-any.whl", "w", zipfile.ZIP_DEFLATED) as zf:
        for arc, data in members.items():
            zf.writestr(arc, data)
    print("wrote", name_ver)

for p in sys.argv[3:]:
    build(p)
