# 取证复核预览 · 取证复核会示例清单（两份独立小档）

- 复核批次（该次选择）：`FR-20261202-01`
- 调查员：调查员 周砚
- 清单提交时间：`2026-12-02T09:00:00+08:00`
- 生成时间：`2026-12-02T11:55:00+08:00`
- 查看顺序：**严格按调查员提交清单的 seq 顺序**；重复引用同一页时逐条保留，不合并、不重排
- 统计：清单 9 条；成功读取 8 条；失败事项 1 条；去重物理页 6 个；重复引用 2 次；已确认 5 条（重验全部一致 5 条）

> 每条正文都是 pdfplumber `Page.extract_text()` 的原样返回；溯源字段可查回**原档路径、原档 SHA-256 与 PDF 实际页号**；`record_id` 标识本次选择中的清单条目，`page_uid` 标识原档中的物理页。

---

## 1. SEL-001 · ✅ EVID-ALPHA / 实际第 1 页（PDF 共 3 页）

- 清单理由：A-1 证人陈述首页，复核会开场核对
- 标签：陈述、首页
- 原档：`evidence_alpha.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_alpha.pdf`
- 原档指纹：`8ac458c304cb7c55018d706f1a14f719e02028747ee9327572dec4cef18a7a34`（2130 bytes）
- 页身份（原档 + 实际页号）：`pg_ae4e77b0b0936dfd`
- 记录身份（该次选择）：`rec_0eedf667c6c94ee7`（review=`FR-20261202-01`，item=`SEL-001`）
- 正文指纹：`bad381a1785f93c8048d31fbd7a42ce9605e5a5a923009e2ed4a8810192547cd`；字符数 258
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：本物理页 `pg_ae4e77b0b0936dfd` 在清单中被引用 2 次（seq [1, 4]）；本条为首次读取，后续重复条目复用同一页对象
- 核对状态：**已确认** by `复核员·周砚` @ `2026-12-02T10:05:00+08:00`（confirmed）；备注：A-1 证人陈述，文字与原档一致；重验（page_uid_matches=✓ content_hash_matches=✓ source_hash_matches=✓）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA
DOCUMENT ID: EVID-ALPHA (independent document A)
EXHIBIT: A-1 WITNESS STATEMENT
SESSION: FR-20261202-01 / FORENSIC REVIEW
TOKEN: ALPHA-P1-7K2Q-2026
Statement: the sealed package reached the evidence desk at 09:12.
```

---

## 2. SEL-002 · ✅ EVID-BETA / 实际第 1 页（PDF 共 3 页）

- 清单理由：B-1 服务器访问日志
- 标签：日志
- 原档：`evidence_beta.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_beta.pdf`
- 原档指纹：`83ab2d73a4f5990ebc3d06a6fd5c8ad9ecd83fbe65941ba513d7a4d639c4c9fb`（2236 bytes）
- 页身份（原档 + 实际页号）：`pg_25639d95b1eaa2d8`
- 记录身份（该次选择）：`rec_423a204cf4278c16`（review=`FR-20261202-01`，item=`SEL-002`）
- 正文指纹：`dd82cf440b2df1b8d706728ae6b6023cb9a5a1d8992373b5d57d45097f0a05f3`；字符数 253
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：本物理页 `pg_25639d95b1eaa2d8` 在清单中被引用 2 次（seq [2, 8]）；本条为首次读取，后续重复条目复用同一页对象
- 核对状态：**已确认** by `复核员·周砚` @ `2026-12-02T10:05:00+08:00`（confirmed）；备注：B-1 登录日志时间线核对无误；重验（page_uid_matches=✓ content_hash_matches=✓ source_hash_matches=✗）；整档 SHA 随补页更新，页身份与正文指纹仍一致（预期版本变化）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA
DOCUMENT ID: EVID-BETA (independent document B)
EXHIBIT: B-1 SERVER ACCESS LOG
TOKEN: BETA-P1-5H7N-2026
Log line: audit-01 logged in from 10.20.0.14 at 08:47.
Log line: export job FR-20261202 started at 08:49.
```

---

## 3. SEL-003 · ✅ EVID-ALPHA / 实际第 2 页（PDF 共 3 页）

- 清单理由：A-2 监管链记录
- 标签：监管链
- 原档：`evidence_alpha.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_alpha.pdf`
- 原档指纹：`8ac458c304cb7c55018d706f1a14f719e02028747ee9327572dec4cef18a7a34`（2130 bytes）
- 页身份（原档 + 实际页号）：`pg_5ed133ff1160de62`
- 记录身份（该次选择）：`rec_543817c646f574a0`（review=`FR-20261202-01`，item=`SEL-003`）
- 正文指纹：`92d7296adec6e47123a29b6052ba9b0b96024b130563792b3a4475a23ebe7f1c`；字符数 230
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：仅本条引用该物理页 `pg_5ed133ff1160de62`
- 核对状态：**已确认** by `复核员·周砚` @ `2026-12-02T10:05:00+08:00`（confirmed）；备注：A-2 监管链记录与签收信息一致；重验（page_uid_matches=✓ content_hash_matches=✓ source_hash_matches=✓）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA
DOCUMENT ID: EVID-ALPHA
EXHIBIT: A-2 CHAIN OF CUSTODY
TOKEN: ALPHA-P2-9M4X-2026
Custody: reviewer Zhou Yan signed for the case at 10:05.
Handover count: 1 box, 2 envelopes, intact seal.
```

---

## 4. SEL-004 · ✅ EVID-ALPHA / 实际第 1 页（PDF 共 3 页）

- 清单理由：重复引用：讨论封装时再次指向 A-1 同一页
- 标签：重复引用
- 原档：`evidence_alpha.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_alpha.pdf`
- 原档指纹：`8ac458c304cb7c55018d706f1a14f719e02028747ee9327572dec4cef18a7a34`（2130 bytes）
- 页身份（原档 + 实际页号）：`pg_ae4e77b0b0936dfd`
- 记录身份（该次选择）：`rec_ebd669711ba5bebc`（review=`FR-20261202-01`，item=`SEL-004`）
- 正文指纹：`bad381a1785f93c8048d31fbd7a42ce9605e5a5a923009e2ed4a8810192547cd`；字符数 258
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：**重复引用**，与 seq 1 （`SEL-001`）指向同一物理页 `pg_ae4e77b0b0936dfd`，两份机器记录共享页对象与正文指纹，可稳定对证
- 核对状态：**已确认** by `复核员·周砚` @ `2026-12-02T10:05:00+08:00`（confirmed）；备注：重复引用 SEL-001；同一 page_uid，正文指纹相同；重验（page_uid_matches=✓ content_hash_matches=✓ source_hash_matches=✓）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA
DOCUMENT ID: EVID-ALPHA (independent document A)
EXHIBIT: A-1 WITNESS STATEMENT
SESSION: FR-20261202-01 / FORENSIC REVIEW
TOKEN: ALPHA-P1-7K2Q-2026
Statement: the sealed package reached the evidence desk at 09:12.
```

---

## 5. SEL-005 · ✅ EVID-BETA / 实际第 2 页（PDF 共 3 页）

- 清单理由：B-2 导出清单
- 标签：清单
- 原档：`evidence_beta.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_beta.pdf`
- 原档指纹：`83ab2d73a4f5990ebc3d06a6fd5c8ad9ecd83fbe65941ba513d7a4d639c4c9fb`（2236 bytes）
- 页身份（原档 + 实际页号）：`pg_41697719fe289cd9`
- 记录身份（该次选择）：`rec_66dd3a7edc4f43d5`（review=`FR-20261202-01`，item=`SEL-005`）
- 正文指纹：`9b6d2bd77eaec236bc97a76f58205c24b53b84999dfa2644f3761a3331487c57`；字符数 237
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：仅本条引用该物理页 `pg_41697719fe289cd9`
- 核对状态：**未确认**（可由确认台账 `confirmations.json` 签认）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA
DOCUMENT ID: EVID-BETA
EXHIBIT: B-2 EXPORT MANIFEST
TOKEN: BETA-P2-8R1W-2026
Manifest: 3 artifacts exported to review workspace.
Note: selection SEL-006 requests B-3, which is pending recovery.
```

---

## 6. SEL-006 · ✅ EVID-BETA / 实际第 3 页（PDF 共 3 页）

- 清单理由：B-3 恢复页；初次核查时该页在档内不存在
- 标签：缺页、待恢复
- 原档：`evidence_beta.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_beta.pdf`
- 原档指纹：`83ab2d73a4f5990ebc3d06a6fd5c8ad9ecd83fbe65941ba513d7a4d639c4c9fb`（2236 bytes）
- 页身份（原档 + 实际页号）：`pg_e08d14b44c902ed2`
- 记录身份（该次选择）：`rec_6f1acfeae7e9c926`（review=`FR-20261202-01`，item=`SEL-006`）
- 正文指纹：`1ed920dd67e756bcc99f4550dac4463172bd31321b782b7e6035e650ee0a906d`；字符数 255
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：仅本条引用该物理页 `pg_e08d14b44c902ed2`
- 核对状态：**已确认** by `复核员·周砚` @ `2026-12-02T11:46:00+08:00`（confirmed）；备注：缺页恢复后补认 B-3，令牌 BETA-P3-6C2D 可对证；重验（page_uid_matches=✓ content_hash_matches=✓ source_hash_matches=✓）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA
DOCUMENT ID: EVID-BETA
EXHIBIT: B-3 RECOVERED PAGE
TOKEN: BETA-P3-6C2D-2026
Recovery: page restored from the backup volume at 2026-12-02 11:40.
Result: checklist item SEL-006 is now readable and cross-checkable.
```

---

## 7. SEL-007 · ✅ EVID-ALPHA / 实际第 3 页（PDF 共 3 页）

- 清单理由：A-3 照片日志
- 标签：照片
- 原档：`evidence_alpha.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_alpha.pdf`
- 原档指纹：`8ac458c304cb7c55018d706f1a14f719e02028747ee9327572dec4cef18a7a34`（2130 bytes）
- 页身份（原档 + 实际页号）：`pg_cc68f1108d44292e`
- 记录身份（该次选择）：`rec_ddc5377d09dce897`（review=`FR-20261202-01`，item=`SEL-007`）
- 正文指纹：`3f52e126facbc731a51eafe5fb3acd163c263c92f1d235d53a3211518fd2e7c0`；字符数 174
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：仅本条引用该物理页 `pg_cc68f1108d44292e`
- 核对状态：**未确认**（可由确认台账 `confirmations.json` 签认）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA
DOCUMENT ID: EVID-ALPHA
EXHIBIT: A-3 PHOTO LOG
TOKEN: ALPHA-P3-3T8V-2026
Photo log: 12 frames registered; contact sheet attached.
```

---

## 8. SEL-008 · ✅ EVID-BETA / 实际第 1 页（PDF 共 3 页）

- 清单理由：重复引用：比对登录时间时第二次引用 B-1
- 标签：重复引用
- 原档：`evidence_beta.pdf` → `/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_beta.pdf`
- 原档指纹：`83ab2d73a4f5990ebc3d06a6fd5c8ad9ecd83fbe65941ba513d7a4d639c4c9fb`（2236 bytes）
- 页身份（原档 + 实际页号）：`pg_25639d95b1eaa2d8`
- 记录身份（该次选择）：`rec_ea218ead251270c1`（review=`FR-20261202-01`，item=`SEL-008`）
- 正文指纹：`dd82cf440b2df1b8d706728ae6b6023cb9a5a1d8992373b5d57d45097f0a05f3`；字符数 253
- 提取引擎：pdfplumber `0.11.11`，extract_text 参数 `{}`
- 同页引用：**重复引用**，与 seq 2 （`SEL-002`）指向同一物理页 `pg_25639d95b1eaa2d8`，两份机器记录共享页对象与正文指纹，可稳定对证
- 核对状态：**未确认**（可由确认台账 `confirmations.json` 签认）

**正文（pdfplumber 普通提取结果，原样兼容）：**

```text
FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA
DOCUMENT ID: EVID-BETA (independent document B)
EXHIBIT: B-1 SERVER ACCESS LOG
TOKEN: BETA-P1-5H7N-2026
Log line: audit-01 logged in from 10.20.0.14 at 08:47.
Log line: export job FR-20261202 started at 08:49.
```

---

## 9. SEL-009 · ❌ EVID-GAMMA 请求第 1 页

- 清单理由：清单另列的第三份材料；本次未入库，用于演示源档缺失失败事项
- 引用文件：`evidence_gamma.pdf`
- 失败事项代码：`SOURCE_FILE_NOT_FOUND`
- 失败说明：原档不存在: evidence_gamma.pdf (解析为 /Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_gamma.pdf)
- 解析路径：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/58260/workspace/examples/forensic_review/work/docs/evidence_gamma.pdf`
- 原档实际页数：-
- 记录时间：`2026-12-02T11:55:00+08:00`

---

