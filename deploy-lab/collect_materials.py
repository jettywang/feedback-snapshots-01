"""Collect install-material evidence: wheel declarations, real files on disk,
and the exact generated launcher bytes (shebang + import template)."""

from __future__ import annotations

import stat
import zipfile
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
WHEELS_DIR = LAB_DIR / "wheels"
ROOTS_DIR = LAB_DIR / "roots"
EVIDENCE_DIR = LAB_DIR / "evidence"


def collect_wheel_declarations() -> str:
    out: list[str] = []
    out.append("EVIDENCE 01 — WHEEL / METADATA / entry_points / wheel RECORD declarations")
    out.append("=" * 88)
    for wheel in sorted(WHEELS_DIR.glob("*.whl")):
        out.append(f"\n### {wheel.name}  ({wheel.stat().st_size} bytes)")
        with zipfile.ZipFile(wheel) as zf:
            out.append("archive members (mode from zip external_attr):")
            for info in zf.infolist():
                if info.filename.endswith("/"):
                    continue
                mode = (info.external_attr >> 16) & 0o7777
                out.append(f"  {oct(mode):>8s}  {info.file_size:6d}  {info.filename}")
            for wanted in ("WHEEL", "METADATA", "entry_points.txt", "RECORD"):
                matches = [n for n in zf.namelist()
                           if n.endswith(f".dist-info/{wanted}") or
                           (wanted == "RECORD" and n.endswith(".dist-info/RECORD"))]
                for name in matches:
                    out.append(f"\n--- {name} ---")
                    out.append(zf.read(name).decode("utf-8").rstrip())
    return "\n".join(out) + "\n"


def collect_disk_and_launchers() -> str:
    out: list[str] = []
    out.append("EVIDENCE 03 — files actually written under the deployment roots")
    out.append("=" * 88)

    for root in sorted(p for p in ROOTS_DIR.iterdir() if p.is_dir()):
        out.append(f"\n### root tree: {root.relative_to(LAB_DIR)}/")
        files = sorted(p for p in root.rglob("*") if p.is_file())
        for path in files:
            rel = path.relative_to(ROOTS_DIR)
            mode = stat.S_IMODE(path.stat().st_mode)
            out.append(f"  {oct(mode):>7s}  {path.stat().st_size:6d}  roots/{rel}")

    out.append("\n" + "=" * 88)
    out.append("GENERATED / SHIPPED LAUNCHER SOURCE (final bytes on disk)")
    out.append("=" * 88)
    launcher_paths = [
        ROOTS_DIR / "stage/bin/loc-worker",
        ROOTS_DIR / "stage/bin/loc-ops",
        ROOTS_DIR / "stage/bin/locops-helper",
        ROOTS_DIR / "release-launchers/bin/loc-worker",
        ROOTS_DIR / "release-launchers/bin/loc-ops",
        ROOTS_DIR / "release-launchers/bin/locops-helper",
        ROOTS_DIR / "partial/bin/loc-worker",
    ]
    for path in launcher_paths:
        out.append(f"\n--- {path.relative_to(LAB_DIR) if path.exists() else str(path) + '  [ABSENT]'} ---")
        if path.exists():
            mode = stat.S_IMODE(path.stat().st_mode)
            out.append(f"stat: mode={oct(mode)} size={path.stat().st_size} "
                       f"executable={os_access_x(path)}")
            out.append(path.read_text(encoding="utf-8").rstrip())
        else:
            out.append("(file not written by the mapping)")

    out.append("\n" + "=" * 88)
    out.append("EXPLICIT data/headers scheme payloads")
    out.append("=" * 88)
    for payload in [
        ROOTS_DIR / "stage/share/locops/marker.txt",
        ROOTS_DIR / "release/share/locops/marker.txt",
        ROOTS_DIR / "stage/include/locops/locops.h",
        ROOTS_DIR / "release/include/locops/locops.h",
    ]:
        out.append(f"\n--- {payload.relative_to(LAB_DIR) if payload.exists() else payload + ' [ABSENT]'} ---")
        if payload.exists():
            out.append(payload.read_text(encoding="utf-8").rstrip())
    return "\n".join(out) + "\n"


def os_access_x(path: Path) -> bool:
    import os
    return os.access(path, os.X_OK)


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    e01 = collect_wheel_declarations()
    (EVIDENCE_DIR / "01-wheel-declarations.txt").write_text(e01, encoding="utf-8")
    print(f"wrote evidence/01-wheel-declarations.txt ({len(e01.splitlines())} lines)")

    e03 = collect_disk_and_launchers()
    (EVIDENCE_DIR / "03-disk-and-launchers.txt").write_text(e03, encoding="utf-8")
    print(f"wrote evidence/03-disk-and-launchers.txt ({len(e03.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
