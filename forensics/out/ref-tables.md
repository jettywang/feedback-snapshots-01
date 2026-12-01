# 两份按时间排序的 ref→提交映射表（离线证据）

## OBS-1 — 第一次采集（事故响应初期）

- 表文件：`evidence/refs-observation-01-20261124.tsv`
- 采集时间：2026-11-24T10:15:07+08:00 ~ 2026-11-24T10:16:02+08:00（Asia/Shanghai (UTC+8)）
- 采集方式：本地离线保存的 ref→提交映射：对 GitHub 与 GitLab 两个远端分别执行 git ls-remote --heads --tags <remote-url>，将输出按 row_id 结构化落表；表内每行保留原始 ref 全名与对象 SHA。

| row_id | 采集时间 | host | ref_name | ref_kind | object_sha | 备注 |
|---|---|---|---|---|---|---|
| `R-GH-MAIN-O1` | 2026-11-24T10:15:07+08:00 | github.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | 主干基线，两次观察间未移动 |
| `R-GH-BR-REL-O1` | 2026-11-24T10:15:07+08:00 | github.com | `refs/heads/release` | branch | `7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01` | 首次采集时同名分支 release 的 tip；与同名标签指向不同对象 |
| `R-GH-TAG-REL-O1` | 2026-11-24T10:15:07+08:00 | github.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | 轻量标签 release 直接指向发布提交；即链接 L4 的固定提交 |
| `R-GL-MAIN-O1` | 2026-11-24T10:16:02+08:00 | gitlab.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | GitLab 镜像 main 与 GitHub 一致 |
| `R-GL-BR-REL-O1` | 2026-11-24T10:16:02+08:00 | gitlab.com | `refs/heads/release` | branch | `7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01` | 首次采集时 GitLab 镜像 release 与 GitHub 分支 tip 一致 |
| `R-GL-TAG-REL-O1` | 2026-11-24T10:16:02+08:00 | gitlab.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | GitLab 镜像同名标签指向同一固定提交 |

## OBS-2 — 第二次采集（复盘前复核）

- 表文件：`evidence/refs-observation-02-20261201.tsv`
- 采集时间：2026-12-01T22:40:31+08:00 ~ 2026-12-01T22:41:05+08:00（Asia/Shanghai (UTC+8)）
- 采集方式：与 OBS-1 相同的本地采集流程，使用同一套行 schema 与 row_id 命名规则，便于逐行比对 ref 是否移动。

| row_id | 采集时间 | host | ref_name | ref_kind | object_sha | 备注 |
|---|---|---|---|---|---|---|
| `R-GH-MAIN-O2` | 2026-12-01T22:40:31+08:00 | github.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | 主干基线仍未移动 |
| `R-GH-BR-REL-O2` | 2026-12-01T22:40:31+08:00 | github.com | `refs/heads/release` | branch | `d4e7b2a91c3f5e8d6042b7a19c3e5f80246bd173` | 分支已移动：release tip 由 OBS-1 的 7a1c9e2f 变为 d4e7b2a9（事故后修复提交） |
| `R-GH-TAG-REL-O2` | 2026-12-01T22:40:31+08:00 | github.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | 标签 release 未重指，仍为 L4 固定提交 9f3c1a7b |
| `R-GL-MAIN-O2` | 2026-12-01T22:41:05+08:00 | gitlab.com | `refs/heads/main` | branch | `0e5c2f9a8b1d4763a2f9c0e5d8b7a136f4029c58` | GitLab 镜像 main 与 GitHub 一致 |
| `R-GL-BR-REL-O2` | 2026-12-01T22:41:05+08:00 | gitlab.com | `refs/heads/release` | branch | `7a1c9e2f4b6d8035a1c7e9f2468b0d13579ace01` | GitLab 镜像 release 未跟随 GitHub 移动，仍停在 OBS-1 的 7a1c9e2f |
| `R-GL-TAG-REL-O2` | 2026-12-01T22:41:05+08:00 | gitlab.com | `refs/tags/release` | tag | `9f3c1a7b2e4d4f6a8b0c1d2e3f405162738495aa` | GitLab 镜像同名标签仍指向同一固定提交 |
