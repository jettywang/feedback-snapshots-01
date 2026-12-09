# SS-261208-W20 交付入口：APSW 虚表影子汇总的崩溃恢复演练

本目录是题目 **SS-261208-W20** 的功能交付，全部实现与可核验演练位于
[`w20_drill/`](w20_drill/README.md)。

**一键验收（在本仓库根目录执行，退出码 0 即全部判据通过）：**

```sh
.venv/bin/python -m w20_drill run-all
# 或： ./run_w20_drill.sh
```

**快速测试（含真实子进程崩溃调度，约 10 秒）：**

```sh
.venv/bin/python -m pytest w20_drill -q
```

**最近一次全规模验收报告：** [`w20_drill/reports/drill-report.json`](w20_drill/reports/drill-report.json)

验收覆盖题目全部硬性要求：

- 外层事务 `SAVEPOINT w20_sp`、一笔跨进程并行写、影子状态刚更新附近的 `os._exit` 异常退出（场景 s1/s2/s0）。
- 独立进程重开后三方比对：实表 `rec` 重算聚合 ↔ APSW 虚表 `group_summary` ↔ 确认计数 `rcv_meta.published_seq / confirmed_points` 与 `point_log` 台账。
- 确认指针 + 原子发布保证任何半时点都不被健康读发布；读者采样断言全程只读到已确认点。
- 负控 s3 精确复现题述事故：主数据回滚/崩溃后虚表汇总已增加，独立重开后差值 `(4000,12000)` 原样存在。
- 实测（600,000 行 / 65.04 MiB 演练库）：恢复功能健康读 P99 相对无恢复虚表的最大增量约 0.0035 ms（预算 15 ms）；恢复/确认增量状态文件差分约 28 KiB（预算 16 MiB）。

设计与判据映射详见 [`w20_drill/README.md`](w20_drill/README.md)。
