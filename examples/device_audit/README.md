# 设备类型说明离线核对示例（cstruct-audit）

安全审核场景：部署包随附的类型说明（由 `cstruct-stubgen` 生成的 `*.pyi` 类型桩）必须与
已批准的设备定义（`*.cs`）对应。本目录提供一套完全离线、可复跑的核对工作台，以及题面要求的
四个验收场景。核对工具位于 `dissect/cstruct/tools/audit.py`，命令名 `cstruct-audit`
（已注册到 `pyproject.toml` 的 `[project.scripts]`）。

## 它解决什么

- 类型说明里的外层结构同名，不代表传递依赖一致：间接引用的本地结构或别名的真实字段布局
  可能已被替换。
- 核对输出同时给出**摘要指纹、相关结构名、实际引用图（含别名链）、逐字段差异和具体定义位置**，
  负责人可以用本地 `cstruct` 类型对象与原始 `*.cs` 文本逐项确认。
- 批准定义按**内容**标识（每个文件的 SHA-256 + 相对逻辑路径 + 目录内容指纹），整棵目录
  整体移动到任意路径后结论不变。
- 核对过程不导入、不执行部署包代码：`*.pyi` 只用 `ast` 当数据解析，`*.cs` 用
  `dissect.cstruct` 解析成本地类型对象。原来的说明生成入口 `cstruct-stubgen` 保持不变；
  核对中的文本一致性检查复用同一个生成核心 `stubgen.generate_cstruct_stub` 作为重放预言机。

## 目录布局

```
examples/device_audit/
├── README.md
├── run_demo.py                     # 一键复跑全部场景并产出 reports/
├── definitions/
│   ├── approved/                    # 已批准设备定义树（整体移动即场景 02）
│   │   ├── device/device.cs       # 最外层 DevicePacket + 别名 device_packet_t
│   │   ├── link/frame.cs           # Frame/FrameHeader + 别名 frame_t/frame_header_t
│   │   └── sensor/sensor.cs       # 间接依赖 SensorPayload/SensorReading/SensorKind
│   └── swapped/
│       └── sensor_layout_v2.cs     # 换依赖：同名类型，间接字段布局已改
├── packages/
│   ├── approved_device/
│   │   ├── device_types.py         # 部署包 A 的生成模块（沿用 stubgen 用法）
│   │   └── device_types.pyi        # 用 cstruct-stubgen 生成的随包类型说明 A
│   └── swapped_device/
│       ├── device_types.py         # 部署包 B：外层同名，仅换间接传感器依赖
│       └── device_types.pyi        # 随包类型说明 B
├── .work/                          # run_demo 自动生成：挪目录副本与重批准树
└── reports/                        # 离线核对输出（text + json + run-summary.json）
```

引用链（两份说明的最外层同名，均为 `DevicePacket`）：

```
DevicePacket.device: frame: Frame   (字段使用别名 frame_t -> Frame)
  └─ Frame.payload: SensorPayload
       ├─ SensorPayload.kind: SensorKind (enum)
       └─ SensorPayload.reading: SensorReading
```

变异点只在间接层：`SensorReading.value` 由 `uint16` 改为 `uint32`、新增 `unit` 字段、
`SensorPayload.sample_count` 由 `uint16` 改为 `uint32`、别名 `sensor_value_t` 目标由
`uint16` 改为 `uint32`。`DevicePacket` 的名字和直接字段完全不变。

## 一键复跑

在仓库根目录、使用项目虚拟环境：

```sh
.venv/bin/python examples/device_audit/run_demo.py
```

脚本会：用保留入口 `.venv/bin/cstruct-stubgen`（或 `python -m dissect.cstruct.tools.stubgen`）
重新生成两份 `*.pyi`；复制批准树到 `.work/moved-approved`；用换入依赖组装
`.work/reapproved`；然后执行四次 `cstruct-audit verify` / 一次 `inspect`，把文本与 JSON
报告写入 `reports/`。

最近一次实测结果（Python 3.12 + 本仓库可编辑安装）：

| 场景 | 命令要点 | 退出码 | 结论 |
| --- | --- | --- | --- |
| 01 说明 A 对批准定义 | `verify packages/approved_device/device_types.pyi --approved definitions/approved --outer DevicePacket` | 0 | `MATCH`，0 项发现，重生成文本与随包 `.pyi` 完全一致 |
| 02 批准树整体挪目录 | 同上但 `--approved .work/moved-approved` | 0 | `MATCH`，目录内容指纹与每文件哈希与 01 相同 |
| 03 说明 B 对批准定义 | `verify packages/swapped_device/device_types.pyi --approved definitions/approved --outer DevicePacket` | 2 | `MISMATCH`，6 项发现，全部定位到 `sensor/sensor.cs` 的具体行与影响链 |
| 04 换依赖后重批准 | 说明 B 对 `--approved .work/reapproved`（传感器已换 v2） | 0 | `MATCH` |
| 00 本地类型对象图 | `inspect --approved definitions/approved --outer DevicePacket` | 0 | 输出引用图、布局摘要与来源行 |

关键摘要指纹：

- 批准树内容指纹（移动前后不变）：
  `68b8a7ce8c0b10fdf6cd2c3099ebafa17aebed633929ea7a1a277a5f04a4d9c0`
- `DevicePacket` 传递布局摘要：
  `643a9c68d9fed9c839ba5394d60e0976c42752a527020de145b591d3d2dc5b20`
- 换依赖并重批准后的树指纹：
  `c6a505d6f3c643ada936323d2615580bd0619f57a8e45eb4be0458af12472f2f`

场景 03 的代表性发现（完整内容见 `reports/03-package-b-mismatch-indirect-layout.txt` 与
`.json`）：

- `field-type-changed` `SensorReading.value`：说明 `_cs.uint32` vs 批准 `uint16`，
  归属 `definitions/approved/sensor/sensor.cs:15`，影响链
  `DevicePacket → frame:Frame → payload:SensorPayload → reading:SensorReading`。
- `field-added-in-description` `SensorReading.unit`：批准定义无此字段，归属
  `sensor/sensor.cs:14`（结构起始行）。
- `field-type-changed` `SensorPayload.sample_count`：`uint32` vs `uint16`，
  归属 `sensor/sensor.cs:23`。
- `alias-target-changed` `sensor_value_t`：说明指向 `uint32`，批准指向 `uint16`，
  归属 `sensor/sensor.cs:27`。
- `generated-text-differs`：用同一 stubgen 核心按批准类型对象重生成的文本与随包说明的
  unified diff，只包含上述间接结构的改动 hunk，外层 `DevicePacket` 段不变。

## 对真实部署包的用法

```sh
# 1) 沿用原有生成入口（未改动），从部署包的生成模块产出类型说明
cstruct-stubgen /path/to/deployment-package

# 2) 离线核对随包 .pyi 与批准的 .cs 树（可重复 --outer 指定同名最外层结构）
cstruct-audit verify /path/to/deployment-package/device_types.pyi \
    --approved /path/to/approved-device-definitions \
    --outer DevicePacket \
    --format json --output audit-report.json

# 3) 只查看批准定义在本地类型对象中的引用图与布局摘要
cstruct-audit inspect --approved /path/to/approved-device-definitions \
    --outer DevicePacket --format text
```

退出码：`0` = `MATCH`（`inspect` 始终为 0）；`2` = `MISMATCH`（发现布局/别名/文本不一致）；
`1` = 输入或定义解析错误。文本报告面向审核负责人，JSON 报告包含完整结构化证据
（文件哈希、声明行号、别名、引用边、字段级差异、影响链、stubgen 重放 diff）。

Python API 同样可用：`dissect.cstruct.tools.audit.run_verify(description, approved, outers=[...])`
与 `run_inspect(approved, outers=[...])`；测试见 `tests/test_tools_audit.py`。

## 审核核对要点

1. 看 `核对结论` 与退出码；`MATCH` 且 `text_check.identical=true` 表示说明与批准定义
   在同一生成核心下逐字一致。
2. 看 `批准设备定义` 的文件清单、SHA-256 与 `目录内容指纹`：挪目录后逻辑路径与哈希不变。
3. 看 `别名与真实目标` 和 `实际引用图`：确认每个被引用的本地结构/别名都有
   `文件:行号` 归属；别名使用位置（如 `frame_t` 用于 `device/device.cs:10`）也会列出。
4. 不一致时按 `核对发现` 的 `归属定义` 与 `影响链` 定位是哪个依赖定义的哪一行布局发生变化，
   即使最外层结构名保持不变。
