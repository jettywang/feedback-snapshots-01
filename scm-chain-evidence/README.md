# scm-chain-evidence

setuptools-scm 双生包同标签链路取证的完整证据包。主报告见上级目录
`../SCM_CHAIN_AUDIT_REPORT.md`（本目录另有一份副本 `REPORT.md`）。

## 内容

- `REPORT.md` — 取证报告（结论、链路、证据独立性裁定、复现步骤）。
- `results/` — 全部结构化证据：Git 事实与清单、仪器入口、版本/文件探针 JSON、
  tar 清单与成员 sha256、重做比对、`07-claim-verification.txt`（48/48 PASS）。
- `logs/` — CLI、探针、两次原构建、两次解包重做构建的完整日志。
- `dist/alpha|beta/*.tar.gz` — 两个逐包原始 sdist。
- `rebuild-dist/alpha|beta/*.tar.gz` — 从解包 sdist 重做的二代 sdist。
- `unpack/` — 原始 sdist 解包树；`rebuild-unpack/` — 重做包解包树。
- `scripts/` — 可复跑脚本：`setup_fixture.sh`、`probe_instrument.py`、
  `probe_chain.py`、`compare_redo.py`、`verify_claims.py`。
- `fixture-repo.bundle` — 对照仓完整 Git 历史（`git bundle verify` 通过，
  含 `main` 与标签 `v1.0.0`，均指向 `fd30360`）。
- `repo/` — 对照仓工作树快照（含 alpha/beta 源码与构建生成的 egg-info；
  为规避本会话沙箱对工作区内 `.git/config` 等文件的写入限制，副本不含 `.git`）。

## 权威运行位置

实验实际运行在 `$TMPDIR/scm-chain-58592/`（即
`/tmp/claude-501/scm-chain-58592`），那里保留着可直接 `git` 操作的完整
对照仓 `repo/` 与通过的 `scripts/verify_claims.py`。在你自己的终端中
（无本沙箱限制）可用 bundle 还原仓库：

```sh
git clone fixture-repo.bundle fixture-repo
bash scripts/setup_fixture.sh   # 或直接使用 $TMPDIR 下的既有运行目录
```

核验器只依赖 Python 标准库，用工作区 `.venv/bin/python`（或任意 Python 3.10+）
运行 `scripts/verify_claims.py` 即可复现 48 项断言；在本副本内运行时，
它默认按脚本位置查找同级 `repo/`，若该目录无 `.git`，请改在
`$TMPDIR/scm-chain-58592` 运行同一份脚本。
