# 固定时钟演练与离线留存判定

目的：在不改动系统时钟的前提下，复现 Loguru 在 DST 回退重复小时、墙钟回拨、
普通时点下各层证据保留了什么，并验证离线解析不得借用解析机当前时区。

## 运行

```sh
# 1) 生产侧：固定时钟生成三类日志（展示时区固定为 America/New_York）
TZ=America/New_York .venv/bin/python drill/fixed_clock_drill.py

# 2) 离线侧：解析机时区刻意钉成 UTC，截止点落在两个候选 epoch 之间
TZ=UTC .venv/bin/python drill/offline_judge.py drill/logs \
    --archive-zone America/New_York --cutoff 2026-11-01T06:00:00Z
```

## 证据层级（判定器按此优先级）

1. `serialize=True` 的 JSONL：`record.time.timestamp` 即 UTC epoch，确定无疑。
2. 文本行内显式偏移（0.8.0 默认格式含 `Z`）：可直接换算 UTC，确定。
3. 历史 naive 文本：只允许重新挂载**归档时声明**的时区；DST 回退小时得到
   fold=0/1 两个候选 epoch。若两者分居截止点两侧，输出 `UNCERTAIN`，不猜测。

## 文件

- `clock_ctl.py`：固定时钟控制，规避 freezegun#348（`datetime.now` 与
  `time.localtime` 口径不一致、缩写名不可变、文件 ctime 不跟随冻结时钟）。
- `fixed_clock_drill.py`：生成 `app.jsonl`、`app.aware.txt`、
  `app.legacy-naive.txt` 与一个轮转文件名样本。
- `offline_judge.py`：基于 `logger.parse`（纯正则、不推断时区）的留存判定。
