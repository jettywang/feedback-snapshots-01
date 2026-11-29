# Loopback / Linux cooked 离线对账夹具

为 dpkt 接入做的离线验收：同一条 IPv6/UDP 业务流被三个采集端各记录一次，
每个抓包文件只含一种链路类型，确认合并流量统计时哪些维度有证据、哪些不能补。

## 三份合成抓包

| 采集端 | 链路类型 | linktype | 方向证据 | 接口证据 |
| --- | --- | --- | --- | --- |
| `loopback_endian.pcap` | BSD null / loopback (`DLT_NULL`) | 0 | 无 | 无 |
| `linux_sll_v1.pcap` | Linux cooked v1 (`DLT_LINUX_SLL`) | 113 | 有（packet type 0/4） | 无 |
| `linux_sll_v2.pcap` | Linux cooked v2 (`DLT_LINUX_SLL2`) | 276 | 有（packet type 0/4） | 有（1 起的 interface index） |

- 三份文件承载完全相同的网络层字节（同一条双向 IPv6/UDP 流，两个数据报）。
- loopback 文件内两个 null 头分别使用大端、小端的 `AF_INET6=30`，覆盖字节序。
- cooked 方向：`type=4`（sent by us）计为 outbound，`type=0`（to us）计为 inbound。
- 只有 SLL2 携带 interface index；loopback 与 SLL v1 统一进 `unknown-interface` 桶。

## 对账规则

1. 按容器声明（pcap 全局头 linktype）选择 `dpkt.Loopback` / `dpkt.SLL` / `dpkt.SLL2`
   解包，剥离链路容器后恢复原始 IPv6 字节。
2. 逐档核对：每个采集端恢复出的 IPv6 报文、UDP 载荷、5 元组必须与共享业务流逐字节一致，
   IPv6 `plen` 与线上传输层长度自洽。
3. 协议统计允许跨采集端汇总（UDP/IPv6 的包数、网络层字节、业务载荷字节）。
4. 方向、接口只在记录本身携带该信息时计入分组，绝不跨采集端回填。

## 运行

```bash
# 端到端：生成 pcap、逐档核对、打印合并报表
.venv/bin/python run_recon.py [输出目录]

# pytest 验收（含两类错误做法的反向断言）
.venv/bin/python -m pytest offline_recon/ -o addopts=""
```

## 必须被断言检出的错误做法

`assert_report_invariants` 与测试固定以下底线，对应反例见 `test_recon.py`：

- 仅因载荷相同就把多次观测去重：观测数必须保持 3 采集端 × 2 数据报 = 6，
  `test_payload_dedup_must_be_detected` 用去重后的报表断言抛 `ReconciliationError`。
- 把 cooked 的方向补给 loopback：loopback 观测的 `direction` 必须恒为 `None`，
  `test_loopback_direction_backfill_must_be_detected` 回填后断言失败。
- 丢掉任一采集端：`test_dropping_a_capture_must_be_detected` 断言三采集端缺一不可。

## 报表如何区分证据等级

- 三次实际观测：`MergedReport.observation_count == 6`，协议总量按 6 条汇总。
- 已知方向：仅 4 条 cooked 记录进入 inbound/outbound 分组；loopback 不出现方向行。
- 不能归到已知接口：loopback 与 SLL v1 共 4 条进入 `unknown-interface`；
  仅 SLL2 的 2 条归入具名接口（index=3）。
