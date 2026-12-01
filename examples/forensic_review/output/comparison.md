# 预览 ↔ 机器记录对照

| seq | 清单条目 | 预览小节标题 | 机器记录 record_id | 页对象 page_uid | 正文指纹(前12) | 正文首行（预览正文） | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | SEL-001 | 1. SEL-001 · ✅ EVID-ALPHA p1 | rec_0eedf667c6c94ee7 | pg_ae4e77b0b0936dfd | bad381a1785f | FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA | ✅ 已确认（复核员·周砚） |
| 2 | SEL-002 | 2. SEL-002 · ✅ EVID-BETA p1 | rec_423a204cf4278c16 | pg_25639d95b1eaa2d8 | dd82cf440b2d | FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA | ✅ 已确认（复核员·周砚） |
| 3 | SEL-003 | 3. SEL-003 · ✅ EVID-ALPHA p2 | rec_543817c646f574a0 | pg_5ed133ff1160de62 | 92d7296adec6 | FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA | ✅ 已确认（复核员·周砚） |
| 4 | SEL-004 | 4. SEL-004 · ✅ EVID-ALPHA p1 | rec_ebd669711ba5bebc | pg_ae4e77b0b0936dfd | bad381a1785f | FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA | ✅ 已确认（复核员·周砚） |
| 5 | SEL-005 | 5. SEL-005 · ✅ EVID-BETA p2 | rec_66dd3a7edc4f43d5 | pg_41697719fe289cd9 | 9b6d2bd77eae | FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA | ✅ 已读取·未确认 |
| 6 | SEL-006 | 6. SEL-006 · ✅ EVID-BETA p3 | rec_6f1acfeae7e9c926 | pg_e08d14b44c902ed2 | 1ed920dd67e7 | FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA | ✅ 已确认（复核员·周砚） |
| 7 | SEL-007 | 7. SEL-007 · ✅ EVID-ALPHA p3 | rec_ddc5377d09dce897 | pg_cc68f1108d44292e | 3f52e126facb | FORENSIC REVIEW DEMO - SOURCE EVIDENCE ALPHA | ✅ 已读取·未确认 |
| 8 | SEL-008 | 8. SEL-008 · ✅ EVID-BETA p1 | rec_ea218ead251270c1 | pg_25639d95b1eaa2d8 | dd82cf440b2d | FORENSIC REVIEW DEMO - SOURCE EVIDENCE BETA | ✅ 已读取·未确认 |
| 9 | SEL-009 | 9. SEL-009 · ❌ SOURCE_FILE_NOT_FOUND | - | - | - | 原档不存在: evidence_gamma.pdf (解析为 /Users/apple/Doc… | 失败 `SOURCE_FILE_NOT_FOUND` |

**对照读法**

- 每一行对应调查员清单中的一条选择，`seq` 顺序与 `preview.md` 小节、`records.jsonl` 行序完全一致。
- 预览标题中的 `source_id + 实际页号` 对应机器记录 `identity.page_uid`（原档+实际页号的稳定对象）。
- 预览正文代码块是 `extraction.text` 的原样渲染；`content_hash` 是该文本的 SHA-256 前 12 位。
- 重复引用（SEL-004 同 SEL-001；SEL-008 同 SEL-002）拥有不同 `record_id`，但 `page_uid` 与 `content_hash` 相同。
- 失败行在 `failures.jsonl` 中有完整失败事项；机器记录中 `status="failed"`。
