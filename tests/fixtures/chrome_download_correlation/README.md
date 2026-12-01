# 下载链多来源接合证据 —— 小型浏览器档案替身

这个目录是为“同一链接两条下载记录”的调查问题准备的确定性 Chrome 档案替身，
对应 `pyhindsight/download_correlation.py` 的端到端验收场景。

## 场景安排

同一个链接 `https://downloads.example.net/public/evidence-pack.zip` 发生了
**两次正常完成的下载**（不同任务、不同时间、不同落盘文件名）：

| 下载事件 | 稳定 GUID | 开始时间（UTC，PRTime 微秒原值） | 目标文件 | 出现的来源 |
| --- | --- | --- | --- | --- |
| DL-001（第一次） | `7d2f9a4c-3b6e-4f2a-9c81-0a5e7d3b6f21` | 2026-11-20 09:15:07.123456（raw `13439639707123456`） | `.../Downloads/evidence-pack.zip` | History SQLite `downloads` 行 id=1 **＋** `shared_proto_db` LevelDB key `21_<GUID_A>` seq=1 |
| DL-002（第二次） | `8e30a05d-4c7f-403b-9d92-1b6f8e4c7a32` | 2026-11-20 14:42:31.654321（raw `13439659351654321`） | `.../Downloads/evidence-pack (1).zip` | 仅 History SQLite `downloads` 行 id=2（可读区域内） |

第一次下载横跨两个来源，两个来源用同一个稳定 GUID 接合；第二次下载 GUID 不同、
时间相差约 5.5 小时、文件名带 Chrome 的 `(1)` 重复后缀，因此是确有第二次下载，
不能凭相同 URL 合并。

## 不完整来源

`profile/shared_proto_db/000003.log` 在第一条有效 proto 记录之后写入了
7 字节零填充块头和一条被 LevelDB 读取器跳过的尾部记录（形状与
`tests/test_leveldb_damaged_log.py` 的损坏日志一致，尾部恰好是 GUID_B 的 proto
条目）。真实解析路径会：

- 保留并解析 GUID_A 的 proto 痕迹（`ParseResult(count=1, unparsed_sources=1)`）；
- 上报 `000003.log` 损坏及跳过字节数、首个偏移与原因；
- 在关联报告中把 `chrome.shared_proto_db.downloads` 标记为 `partial`，
  两个事件都带 `pending_verification`，并在 `verification_queue` 中给出复核动作
  （尾部可能还有未恢复的 GUID_B proto 痕迹）。

History 来源完整（2 行），其 `ArtifactResult` 为 complete。

## 目录内容

- `make_fixture.py` —— 固定种子生成器（无随机数、无当前时间），用仓库自带的
  `DownloadDBEntry` protobuf 序列化真实 LevelDB 写批记录，并创建 v115 列集的
  `History` SQLite。
- `profile/History` —— 生成的 Chrome History 数据库（`downloads` +
  `downloads_url_chains`，检测为 Chrome 115+ 结构）。
- `profile/shared_proto_db/000003.log` —— 生成的 LevelDB 日志（1 条有效记录 +
  损坏尾部）。

## 重新生成与复核

```sh
# 重新生成默认 profile/（可重复执行，结果确定）
.venv/bin/python tests/fixtures/chrome_download_correlation/make_fixture.py

# 生成到任意目录，便于单独重验
.venv/bin/python tests/fixtures/chrome_download_correlation/make_fixture.py --out /tmp/corr-profile

# 运行关联导出
.venv/bin/python -m pyhindsight.download_correlation \
  -i tests/fixtures/chrome_download_correlation/profile \
  -o /tmp/corr-investigation

# 或走主 CLI
.venv/bin/python hindsight.py \
  -i tests/fixtures/chrome_download_correlation/profile \
  -o /tmp/corr-out -f correlation --nocopy

# 验收测试
.venv/bin/python -m pytest -q -o addopts= tests/test_download_correlation.py
```

导出的 `*.correlation.json` / `*.correlation.md` 中，调查员可以沿
`traces[].locator`（`History` → `downloads.row_id`，或
`shared_proto_db` → `leveldb_key` + `sequence`）回到原记录，逐字段核对
`native_fields` 与原始时间整数/精度，并在 `sources` 与
`verification_queue` 中确认尚不完整的来源是 `shared_proto_db/000003.log`。
