"""End-to-end, reviewable demonstration of file-key rotation recovery.

Run from the repository root::

    .venv/bin/python -m key_rotation_demo.demo

The script generates ephemeral test keys inside a fresh directory under
``$TMPDIR``, exercises one happy-path rotation and every failure stage,
inspects real permission bits / directory state / signer-read identity,
writes ``report.json`` next to the demo roots and exits non-zero if any
check fails.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import platform
import stat
import sys
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from key_rotation_demo.rotation import (  # noqa: E402
        STAGE_AFTER_CONFIRM,
        STAGE_AFTER_POINTER_SWAP,
        STAGE_AFTER_PROMOTE,
        STAGE_AFTER_STAGING,
        FaultyStorageBackend,
        InMemoryBackend,
        KeyBridge,
        KeyRotationStore,
        SimulatedInterruption,
    )
else:
    from .rotation import (  # noqa: E402
        STAGE_AFTER_CONFIRM,
        STAGE_AFTER_POINTER_SWAP,
        STAGE_AFTER_PROMOTE,
        STAGE_AFTER_STAGING,
        FaultyStorageBackend,
        InMemoryBackend,
        KeyBridge,
        KeyRotationStore,
        SimulatedInterruption,
    )

import securesystemslib  # noqa: E402
from securesystemslib.signer import CryptoSigner  # noqa: E402
from securesystemslib.storage import FilesystemBackend  # noqa: E402

CHALLENGE = b"backend-deployment rotation probe :: 2026-12-03"


class Checklist:
    """Collects named pass/fail checks for the final summary and report."""

    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        mark = "PASS" if ok else "FAIL"
        print(f"    [{mark}] {name}" + (f" -- {detail}" if detail else ""))
        return bool(ok)

    @property
    def all_passed(self) -> bool:
        return all(item["ok"] for item in self.checks)


def line(char: str = "=", width: int = 78) -> str:
    return char * width


def section(title: str) -> None:
    print()
    print(line())
    print(f"  {title}")
    print(line())


def render_tree(root: str) -> str:
    """Render actual filesystem modes, sizes and private-key SHA-256."""
    lines: list[str] = []
    if not os.path.exists(root):
        return f"  (missing: {root})"
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel = os.path.relpath(dirpath, root)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        indent = "  " * depth
        dir_stat = os.lstat(dirpath)
        label = os.path.basename(dirpath.rstrip(os.sep)) or root
        lines.append(f"{indent}{stat.filemode(dir_stat.st_mode)}  {label}/")
        for name in filenames:
            path = os.path.join(dirpath, name)
            file_stat = os.lstat(path)
            extra = ""
            if name == "private.pem":
                digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
                extra = f"  sha256={digest[:24]}…"
            lines.append(
                f"{indent}  {stat.filemode(file_stat.st_mode)}  {name}  "
                f"{file_stat.st_size} bytes{extra}"
            )
    return "\n".join(lines)


def make_test_keys() -> tuple[CryptoSigner, CryptoSigner]:
    """Generate two throwaway Ed25519 test key pairs (no key leaves temp)."""
    return CryptoSigner.generate_ed25519(), CryptoSigner.generate_ed25519()


def crash_at(stage: str):
    def hook(actual_stage: str, context: dict[str, Any]) -> None:
        if actual_stage == stage:
            raise SimulatedInterruption(actual_stage, context)

    return hook


def scenario_happy(workdir: Path, checks: Checklist, evidence: dict[str, Any]) -> None:
    section("场景 1 / Happy path：一次完整轮换，同一条桥接切换到新键")
    root = workdir / "01-happy-keystore"
    store = KeyRotationStore(str(root))
    old_key, new_key = make_test_keys()
    old_kid = old_key.public_key.keyid
    new_kid = new_key.public_key.keyid
    print(f"  临时测试根目录 : {root}")
    print(f"  仅用于测试的旧键 keyid = {old_kid}")
    print(f"  仅用于测试的新键 keyid = {new_kid}")

    store.initialize(old_key)
    bridge = KeyBridge(store)
    signature_before = bridge.sign(CHALLENGE)
    checks.check(
        "初始桥接签名身份 = 旧键",
        signature_before.keyid == old_kid,
        f"signature keyid {signature_before.keyid[:16]}…",
    )
    store.load_generation_signer("gen-0001").public_key.verify_signature(
        signature_before, CHALLENGE
    )
    checks.check("旧键材料(经存储接口读取)可验证桥接签名", True)

    print("\n  -- 轮换前实际目录状态与权限 --")
    print(render_tree(str(root)))

    result = store.rotate(new_key)
    confirmation = result.confirmation
    print("\n  -- 同一次更新确认 confirmation.json（权限+内容身份+可用状态）--")
    print(json.dumps(confirmation, indent=2, ensure_ascii=False))

    signature_after = bridge.sign(CHALLENGE)
    checks.check(
        "轮换后同一个 KeyBridge 实例签名身份 = 新键",
        signature_after.keyid == new_kid,
        f"signature keyid {signature_after.keyid[:16]}…",
    )
    checks.check("新签名 keyid 与旧键不同", signature_after.keyid != old_kid)

    new_public = store.load_generation_signer(result.generation).public_key
    new_public.verify_signature(signature_after, CHALLENGE)
    checks.check("新签名可被签名器从存储读取的新公钥验证", True)

    old_public = store.load_generation_signer("gen-0001").public_key
    old_public.verify_signature(signature_before, CHALLENGE)
    checks.check("旧代签名仍可由保留的旧键材料验证（历史连续）", True)

    active = store.resolve_active()
    checks.check(
        "active.json 指针已原子指向新代 gen-0002",
        active.generation == result.generation and active.keyid == new_kid and active.usable,
        f"generation={active.generation} usable={active.usable}",
    )

    private_mode = store._mode(store.private_path(result.generation))
    dir_mode = store._mode(store.generation_dir(result.generation))
    root_mode = store._mode(str(root))
    checks.check("新私钥文件实际权限为 0600", private_mode == 0o600, oct(private_mode or 0))
    checks.check("新键目录实际权限为 0700", dir_mode == 0o700, oct(dir_mode or 0))
    checks.check("密钥根目录实际权限为 0700", root_mode == 0o700, oct(root_mode or 0))

    identity = confirmation["checks"]["identity"]
    checks.check(
        "文件内容身份一致（PEM SHA-256 与身份记录/签名器 keyid 对齐）",
        identity["content_hash_matches_record"]
        and identity["keyid_match"]
        and identity["private_public_match"],
        f"sha256={identity['private_pem_sha256'][:24]}… keyid={identity['signer_keyid'][:16]}…",
    )
    checks.check(
        "可用状态来自真实 sign/verify 往返",
        confirmation["checks"]["availability"]["ok"]
        and confirmation["checks"]["availability"]["verified"],
    )

    print("\n  -- 轮换后实际目录状态与权限 --")
    print(render_tree(str(root)))
    evidence["happy"] = {
        "root": str(root),
        "old_keyid": old_kid,
        "new_keyid": new_kid,
        "rotation_id": result.rotation_id,
        "confirmation": confirmation,
        "tree_after": render_tree(str(root)),
    }


def scenario_failure_stages(workdir: Path, checks: Checklist, evidence: dict[str, Any]) -> None:
    section("场景 2 / 分阶段失败恢复：每个中断点用全新管理器重启对账")
    stages = [
        ("2a-after-staging", STAGE_AFTER_STAGING, "暂存材料写入后、提升前"),
        ("2b-after-promote", STAGE_AFTER_PROMOTE, "新代材料落盘后、统一确认前"),
        ("2c-after-confirm", STAGE_AFTER_CONFIRM, "确认记录写入后、指针切换前"),
        ("2d-after-pointer-swap", STAGE_AFTER_POINTER_SWAP, "指针原子替换后、激活标记前"),
    ]
    evidence["failure_stages"] = []

    for slug, stage, description in stages:
        print(f"\n  --- {slug}：注入中断点 {stage}（{description}）---")
        root = workdir / f"fail-{slug}"
        store = KeyRotationStore(str(root))
        old_key, new_key = make_test_keys()
        old_kid, new_kid = old_key.public_key.keyid, new_key.public_key.keyid
        store.initialize(old_key)
        bridge = KeyBridge(store)
        baseline = bridge.sign(CHALLENGE)
        assert baseline.keyid == old_kid

        interrupted_rid: str | None = None
        interrupted_gid: str | None = None
        try:
            store.rotate(new_key, crash_hook=crash_at(stage))
        except SimulatedInterruption as exc:
            interrupted_rid = exc.context.get("rotation_id")
            interrupted_gid = exc.context.get("generation")
            print(f"    已模拟进程中断：{exc}")
            print(f"    rotation_id={interrupted_rid} generation={interrupted_gid}")
        else:
            checks.check(f"{slug} 应当触发模拟中断", False, "未触发中断")
            continue

        print("    -- 中断现场（真实文件系统状态）--")
        print(render_tree(str(root)))

        # Simulate backend restart: a brand-new manager over the same root.
        restarted = KeyRotationStore(str(root))
        report = restarted.recover(policy="safe")
        print("    -- 重启恢复动作 --")
        for action in report.actions:
            print(f"      · {action}")
        if report.cleaned_paths:
            print(f"      清理临时文件: {[Path(p).name for p in report.cleaned_paths]}")
        if report.quarantined_paths:
            print(f"      隔离未确认材料: {[Path(p).parent.name + '/' + Path(p).name for p in report.quarantined_paths]}")

        bridge_after = KeyBridge(restarted)
        probe = bridge_after.sign(CHALLENGE)
        active = restarted.resolve_active()
        print(f"    恢复后查明当前可用键: generation={active.generation} keyid={active.keyid[:16]}… usable={active.usable}")
        print(f"    桥接实际签名 keyid = {probe.keyid[:16]}…")

        if slug == "2a-after-staging":
            checks.check(f"{slug} 恢复后原桥接仍用旧键", probe.keyid == old_kid)
            checks.check(f"{slug} 中断轮换被标记中止", interrupted_rid in report.aborted_rotations)
            checks.check(
                f"{slug} 暂存私钥已被清理",
                not restarted.exists(restarted.staging_private_path(interrupted_rid)),
            )
        elif slug == "2b-after-promote":
            checks.check(f"{slug} 恢复后原桥接仍用旧键", probe.keyid == old_kid)
            checks.check(f"{slug} 中断轮换被标记中止", interrupted_rid in report.aborted_rotations)
            checks.check(
                f"{slug} 未确认新代私钥已隔离（当前没有第二份可用键）",
                not restarted.exists(restarted.private_path(interrupted_gid)),
            )
            checks.check(f"{slug} 活动指针仍指 gen-0001", active.generation == "gen-0001")
        elif slug == "2c-after-confirm":
            checks.check(f"{slug} 安全恢复保留原键（失败可继续用原桥接）", probe.keyid == old_kid)
            checks.check(
                f"{slug} 已确认轮换进入待激活清单",
                interrupted_rid in report.pending_activations,
            )
            print("    -- 复核通过后执行显式激活 activate_pending()（可复核的更新收尾）--")
            new_active = restarted.activate_pending(interrupted_rid)
            probe_new = KeyBridge(restarted).sign(CHALLENGE)
            checks.check(
                f"{slug} 显式激活后桥接切换到新键",
                probe_new.keyid == new_kid and new_active.generation == interrupted_gid,
                f"keyid={probe_new.keyid[:16]}…",
            )
            restarted.load_generation_signer(new_active.generation).public_key.verify_signature(
                probe_new, CHALLENGE
            )
        elif slug == "2d-after-pointer-swap":
            checks.check(
                f"{slug} 重启对账查明指针已指向新键且材料可用",
                probe.keyid == new_kid and active.generation == interrupted_gid and active.usable,
            )
            checks.check(
                f"{slug} 恢复自动补记激活标记（roll-forward）",
                interrupted_rid in report.recovered_activations,
            )
            restarted.load_generation_signer(active.generation).public_key.verify_signature(
                probe, CHALLENGE
            )

        evidence["failure_stages"].append(
            {
                "stage": slug,
                "rotation_id": interrupted_rid,
                "generation": interrupted_gid,
                "expected_keyid": new_kid if slug == "2d-after-pointer-swap" else old_kid,
                "bridge_keyid_after_recovery": probe.keyid,
                "report": asdict(report),
                "tree_at_interruption": render_tree(str(root)),
            }
        )


def scenario_partial_write(workdir: Path, checks: Checklist, evidence: dict[str, Any]) -> None:
    section("场景 3 / 存储写入中途故障：put 部分写入（模拟 ENOSPC）后恢复")
    root = workdir / "03-partial-write"
    inner = FilesystemBackend()
    faulty = FaultyStorageBackend(
        inner,
        partial_predicate=lambda path: path.endswith(os.path.join("staging", "private.pem")),
        partial_bytes=40,
    )
    store = KeyRotationStore(str(root), backend=faulty)
    old_key, new_key = make_test_keys()
    old_kid, new_kid = old_key.public_key.keyid, new_key.public_key.keyid
    store.initialize(old_key)
    baseline = KeyBridge(store).sign(CHALLENGE)
    assert baseline.keyid == old_kid

    failure: Exception | None = None
    try:
        store.rotate(new_key)
    except Exception as exc:  # noqa: BLE001 - demo reports any storage failure
        failure = exc
        print(f"    存储层写入失败：{type(exc).__name__}: {exc}")
    checks.check("部分写入故障确实使轮换失败", failure is not None)

    print("    -- 故障现场（截断的暂存文件）--")
    print(render_tree(str(root)))
    partial_path = next(
        (p for p in Path(str(root)).rglob("private.pem") if "staging" in p.parts), None
    )
    if partial_path is not None:
        size = partial_path.stat().st_size
        mode = stat.S_IMODE(partial_path.stat().st_mode)
        print(f"    截断暂存私钥: {partial_path} size={size} mode={oct(mode)}")
        checks.check("部分写入留下截断材料且权限仍为 0600", 0 < size < len(new_key.private_bytes) and mode == 0o600)

    restarted = KeyRotationStore(str(root))
    report = restarted.recover()
    probe = KeyBridge(restarted).sign(CHALLENGE)
    checks.check("故障恢复后原桥接继续使用旧键", probe.keyid == old_kid, probe.keyid[:16] + "…")
    checks.check("截断暂存材料已被清理", all("staging" not in p or not Path(p).exists() for p in report.quarantined_paths))
    evidence["partial_write"] = {
        "root": str(root),
        "failure": repr(failure),
        "bridge_keyid_after_recovery": probe.keyid,
        "report": asdict(report),
    }


def scenario_tamper_rollback(workdir: Path, checks: Checklist, evidence: dict[str, Any]) -> None:
    section("场景 4 / 替换后新键材料被篡改：身份校验失败 -> 原子回滚原桥接")
    root = workdir / "04-tamper-rollback"
    store = KeyRotationStore(str(root))
    old_key, new_key = make_test_keys()
    old_kid, new_kid = old_key.public_key.keyid, new_key.public_key.keyid
    store.initialize(old_key)

    interrupted_rid: str | None = None
    interrupted_gid: str | None = None
    try:
        store.rotate(new_key, crash_hook=crash_at(STAGE_AFTER_POINTER_SWAP))
    except SimulatedInterruption as exc:
        interrupted_rid = exc.context.get("rotation_id")
        interrupted_gid = exc.context.get("generation")
    assert interrupted_rid and interrupted_gid

    # Adversarial/disk-corruption overwrite of the new generation's material.
    tampered_path = store.private_path(interrupted_gid)
    FilesystemBackend().put(io.BytesIO(b"-----BEGIN PRIVATE KEY-----\nCORRUPTED-MATERIAL\n"), tampered_path, restrict=True)
    print(f"    已模拟篡改新代材料: {tampered_path}")

    restarted = KeyRotationStore(str(root))
    report = restarted.recover()
    active = restarted.resolve_active()
    probe = KeyBridge(restarted).sign(CHALLENGE)
    print(f"    恢复动作: {report.actions}")
    print(f"    回滚后可用键: generation={active.generation} keyid={active.keyid[:16]}… usable={active.usable}")
    checks.check("检测到活动新键身份/可用性失败并回滚备份指针", report.rolled_back)
    checks.check("回滚后当前可用键是原始旧键", active.generation == "gen-0001" and active.keyid == old_kid and active.usable)
    checks.check("原桥接签名身份恢复为旧键", probe.keyid == old_kid)
    restarted.load_generation_signer("gen-0001").public_key.verify_signature(probe, CHALLENGE)
    evidence["tamper_rollback"] = {
        "root": str(root),
        "rotation_id": interrupted_rid,
        "old_keyid": old_kid,
        "new_keyid": new_kid,
        "report": asdict(report),
    }


def scenario_inmemory_backend(checks: Checklist, evidence: dict[str, Any]) -> None:
    section("场景 5 / 存储实现兼容性：同一套轮换协议跑在 InMemoryBackend 上")
    backend = InMemoryBackend()
    root = "/mem/keystore"
    store = KeyRotationStore(root, backend=backend)
    old_key, mid_key, new_key = make_test_keys() + (CryptoSigner.generate_ed25519(),)
    old_kid, mid_kid, new_kid = old_key.public_key.keyid, mid_key.public_key.keyid, new_key.public_key.keyid
    store.initialize(old_key)
    first = KeyBridge(store).sign(CHALLENGE)
    checks.check("内存后端：初始桥接用旧键", first.keyid == old_kid)

    result = store.rotate(mid_key)
    second = KeyBridge(store).sign(CHALLENGE)
    checks.check("内存后端：正常轮换后用第二键", second.keyid == mid_kid and result.new_keyid == mid_kid)

    # Restart against the same in-memory backend with a crashed third rotation.
    restarted = KeyRotationStore(root, backend=backend)
    crash_rid = None
    try:
        restarted.rotate(new_key, crash_hook=crash_at(STAGE_AFTER_CONFIRM))
    except SimulatedInterruption as exc:
        crash_rid = exc.context.get("rotation_id")
    report = restarted.recover(policy="safe")
    still_mid = KeyBridge(restarted).sign(CHALLENGE)
    checks.check("内存后端：中断后安全恢复保持当前第二键", still_mid.keyid == mid_kid)
    checks.check("内存后端：已确认第三轮换进入待激活", crash_rid in report.pending_activations)
    active_state = restarted.activate_pending(crash_rid)
    third = KeyBridge(restarted).sign(CHALLENGE)
    checks.check("内存后端：显式激活后用第三键", third.keyid == new_kid and active_state.keyid == new_kid)

    print("    内存存储中的材料与权限元数据（全部经 StorageBackendInterface 写入）:")
    for path in sorted(backend._files):  # noqa: SLF001 - demo inspection of own backend
        print(f"      mode={oct(backend.get_mode(path) or 0)}  {path}  ({len(backend._files[path])} bytes)")  # noqa: SLF001
    checks.check(
        "内存后端同样记录私钥 0600 / 目录 0700",
        backend.get_mode(f"{root}/keys/gen-0003/private.pem") == 0o600
        and backend.get_mode(f"{root}/keys/gen-0003") == 0o700,
    )
    evidence["inmemory"] = {
        "backend": "InMemoryBackend",
        "keyid_chain": [old_kid, mid_kid, new_kid],
        "report": asdict(report),
        "files": {p: {"mode": oct(backend.get_mode(p) or 0), "size": len(v)} for p, v in backend._files.items()},  # noqa: SLF001
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    logging.getLogger("securesystemslib").setLevel(logging.ERROR)

    tmp_root = Path(tempfile.mkdtemp(prefix="sslib-key-rotation-demo-", dir=os.environ.get("TMPDIR") or None))
    checks = Checklist()
    evidence: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "securesystemslib": securesystemslib.__version__,
            "tmp_root": str(tmp_root),
        },
        "checks": [],
    }

    print(line())
    print("  securesystemslib 文件型签名键轮换 —— 可复核更新路径与失败恢复演示")
    print(line())
    print(f"  Python          : {sys.version.split()[0]}")
    print(f"  Platform        : {platform.platform()}")
    print(f"  securesystemslib: {securesystemslib.__version__}")
    print(f"  临时工作根目录  : {tmp_root}")
    print("  说明            : 所有密钥均为临时生成的测试键，仅存在于上述临时目录/内存中")

    try:
        scenario_happy(tmp_root, checks, evidence)
        scenario_failure_stages(tmp_root, checks, evidence)
        scenario_partial_write(tmp_root, checks, evidence)
        scenario_tamper_rollback(tmp_root, checks, evidence)
        scenario_inmemory_backend(checks, evidence)
    except Exception as exc:  # noqa: BLE001 - top-level demo guard
        print(f"\n[FATAL] 演示自身抛出未预期异常: {type(exc).__name__}: {exc}")
        import traceback

        traceback.print_exc()
        checks.check("演示流程无未预期异常", False, repr(exc))

    evidence["checks"] = checks.checks
    report_path = tmp_root / "report.json"
    report_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

    section("汇总")
    passed = sum(1 for item in checks.checks if item["ok"])
    total = len(checks.checks)
    for item in checks.checks:
        mark = "PASS" if item["ok"] else "FAIL"
        print(f"  [{mark}] {item['name']}" + (f" -- {item['detail']}" if item["detail"] and not item["ok"] else ""))
    print()
    print(f"  检查结果: {passed}/{total} 通过")
    print(f"  结构化证据报告: {report_path}")
    print(f"  临时演示根目录(保留供人工复核): {tmp_root}")
    print("  清理临时目录: rm -rf " + str(tmp_root))

    return 0 if checks.all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
