# DQM v1 实现验收记录（2026-12-22）

本记录只回答两件事：v0.4 DQM 实现能否经受独立代码审查，以及一个材料完整的运行能否走通正向门禁。它不改变判据校准结论：首轮完整校准未通过，规则澄清后的三项定向复测通过；也不代表真实漏洞已获新证据。

## 1. 独立代码审查

一名全新上下文的审查者只读取 `2534482..HEAD` 的代码、测试和文档，不改文件。审查覆盖资格矩阵、归档摘要、路径引用、旧运行兼容、写入/重算一致性、复核上限与报告投影。Lead 对发现逐项复现、修复并补回归测试；不是第二次独立合规审计。

修复后曾要求原审查者和另一个全新上下文复审，但两次都在返回结果前报 `AUTH 401`，没有审查结论。第三次全新上下文复审随后成功，检查了 `2534482..dce5455`，确认此前九项场景均闭合、没有 blocker/high 缺陷，另提出 1 个 medium、3 个 low 残余问题（见下表）。这些认证失败没有被记成“无新问题”。

审查报告九个问题，全部有可复现场景且已修复：

| 级别 | 问题 | 修复及回归 |
|---|---|---|
| high | 质量 `EXCLUDED` 后，既有 `EVIDENCE_CONFLICT` / 显式 review reason 被不可用快捷路径吞掉，直接持久化 INCONCLUSIVE 而绕过首次复核 | 排除时若已有复核原因且 reviews=0，先回 `REVIEW_REQUIRED` 且不写终态；一次复核后再收敛。`test_excluded_quality_keeps_existing_conflict_review_gate`、`test_excluded_quality_keeps_explicit_review_reason` |
| high | 替换动态证据后，仍计旧独立复核；一次上限还阻止补新复核 | pinned run 归档独立复核时自动写 `extensions.review_binding`（当前 static/dynamic record 与 manifest 摘要）；替换后旧复核 archived 但不再计入，允许当前证据的新复核。`test_replaced_dynamic_evidence_requires_fresh_review` |
| medium | 质量项仅因数组顺序不同就被 zip 拒绝，schema 没要求顺序 | 先验证唯一 id 集合，再按各自 id 校验。`test_quality_item_order_is_not_part_of_the_contract` |
| medium | static 缺失的 pending 丢质量缺口；质量排除在 pending 仍标 `COMPLETED/REPRODUCED` | decision 生成的 gaps 用于 pending；排除分支统一显示 `BLOCKED`、无动态结论及 limitation。`test_pending_and_excluded_quality_are_not_masked` |
| low | pinned run 的动态 limitation 没有 `UNAVAILABLE` 质量投影 | 写入 `policy=dqm-v1, eligibility=UNAVAILABLE, profile=null`，不虚构画像。`test_pinned_limitation_reports_unavailable_quality` |
| low | 保留键 `driver_quality_v1` 可藏在 provenance / observation 等嵌套位置而被 schema 接受 | 统一证据入口递归拒绝非 `extensions.driver_quality_v1` 位置的保留键。`test_reserved_quality_key_is_rejected_outside_top_level` |
| low | 英文 HTML 无质量摘要；中文 HTML 只有三字段，没有原因码 | summary.html 详情渲染 policy/profile/eligibility/reasons/binding；中文 HTML 显示原因码。`test_quality_summary_in_html_and_chinese_reasons` |
| medium | `binding_sha256` 只哈希扩展 JSON，引用日志换内容不改变摘要 | 同时绑定规范化扩展与所有声明引用的归档字节摘要。`test_quality_binding_changes_with_cited_artifact_bytes` |
| medium | 同步改写 metadata 与 run manifest 删除 quality_policy，即可把 pinned run 降回 legacy | init 时把 pin 锚定到 `state.json`，读取核对 state 与 metadata；不一致返回状态冲突，`verdict` 不再覆盖既有裁决。`test_removing_metadata_pin_cannot_downgrade_run` |

### 1.1 最终独立复审发现的残余问题（均已修复）

| 级别 | 问题 | 修复及回归 |
|---|---|---|
| medium | `binding_sha256` 只遍历顶层 `record.refs`，仅通过 `dynamic.log_refs/coverage.refs` 归档的日志变化不会改变摘要 | 绑定 `validate_extension` 已安全读取的全部工件字节；新增 `test_quality_binding_includes_nested_only_archived_artifacts` |
| low | `zero_byte_refs` 只排除顶层 refs，可声明一个仅存在于嵌套归档引用中的非空文件为零字节 | 用所有已归档引用集合拒绝；新增 `test_zero_byte_declaration_cannot_alias_nested_archived_ref` |
| low | 替换动态证据后 `rtc evidence` 返回旧 `review_count`（先读旧 state），与紧接着的 verdict 的 `reviews` 不一致 | 所有分支传当前内存 state；测试断言 replacement 返回 `review_count=0` 且随后 verdict 为 `REVIEW_REQUIRED` |
| low | Markdown 和中文报告缺绑定摘要；中文单页没有质量块，格式不一致 | Markdown/中文总览/详情补全；测试检查五种报告产物均含真实绑定的 SHA-256 及中英文质量字段 |

Lead 补上这四项并提交 `6131a40` 后，原复审者再次只读检查并确认四项全部闭合，无新 blocker/high 功能缺陷；同时指出下述预发布绑定迁移问题（medium），没有再提出其它实现缺陷。复审者对 `6131a40` 的确认已记录在这里；后续只更新迁移文档与交付说明。

### 1.2 预发布运行绑定算法的迁移

成功复审在 `dce5455` 与 `6131a40` 间还识别了一个兼容性变化：后一个提交把全部已归档引用纳入 `binding_sha256`，所以由更早的中间提交生成且引用过嵌套日志的 DQM 裁决，会用旧摘要与新重算摘要不一致。DQM 尚未合并发布，没有已发布用户数据；本阶段不引入长期双算法分支，也不声称跨中间试验提交兼容。

采用明确的预发布迁移：在同一个运行上用当前代码先重跑 `rtc verdict`，再重跑 `rtc report`，最后 `rtc validate`。Lead 用首个正向夹具 `workspace`（运行 `20261222-172449`，旧绑定）实测：迁移前 validate 失败；重跑 verdict 返回 `changed=true` 并更新绑定，报告重生成后 validate 为 true；最终 `workspace-v2` 则从当前代码新建，始终有效。使用者若保留了更早的 v0.4 中间提交试验运行，应执行相同重算；不同源码快照、输入缺失或状态冲突时仍以 validate 报错为准，不自动迁移。

修复保留旧运行读取兼容：没有 `state.quality_policy` 的旧 pinned 运行仍按 metadata；没有任何 state 绑定且无 pin 的旧运行仍走 legacy。无绑定的旧独立复核仍可读；新 pinned 复核由程序生成绑定，不依赖审查者自报。摘要协同的说明已写入设计 §4.1 与使用说明。全量最终回归为 1432 项通过、1 项既有跳过（此前 1420 项，新增 12 项回归）。

## 2. 正向验收

使用独立临时目录 `/tmp/dqm-positive-acceptance-20261222`；仓库里的原案例和 calibration 样本均未修改。夹具是一个明确标注为 synthetic、非漏洞的功能程序：`--status` 打印固定状态行后返回 7，`--ok` 正常返回 0。没有网络服务、目标漏洞、触发输入或安全影响声明。

真实操作与产物：

- macOS arm64，Apple clang 21.0.0 以显式命令、`-Wall -Wextra -Werror` 编译 `target/acceptor.c`，实际退出 0；记录命令、时间、源文件摘要与最终二进制的 SHA-256。
- Driver 为独立的 Python 调用器与 `expectations.json`，两者由 `driver_files` 同时绑定。三次实际调用：`--status` 两次均返回 7 并打印 `acceptance-v1 STATUS=7`；`--ok` 对照返回 0 并打印 `acceptance-v1 OK`。Driver 校验退出码、精确 stdout、空 stderr，记录耗时、二进制摘要和完整日志。
- 工程意见 Q01–Q06、观察 Q07–Q15 全为 PASS；环境时间、编译身份、重复运行、正常对照、版本常量、真实执行、原始回显、代码内异常返回点和跨记录一致性都可从实际生成的引用读取。隔离说明明确限定为无害夹具，不声称真实外部审查。

运行 `20261222-174639`（`workspace-v2`，使用修复后代码）：

| 检查 | 实测结果 |
|---|---|
| `rtc verdict` | `FINAL / CONFIRMED / DYNAMIC_ONLY`，`persisted=true` |
| 画像/资格 | `QUALIFIED / ELIGIBLE`，`reasons=[]`，role `IN_SCOPE` |
| 裁决来源 | static `LIKELY_TRUE`，dynamic `REPRODUCED`，无 quality review 原因 |
| `state.quality_policy` | `dqm-v1` |
| `rtc validate` | `success=true, valid=true` |
| 报告 | JSON/Markdown/英文 HTML/中文 HTML 与中文详情页均生成；五类报告产物都包含相同的真实绑定摘要与有质量摘要；旧无质量字段的格式由原测试覆盖 |
| 复核重算 | 重跑同 verdict 幂等，裁决与报告摘要不变；重跑 validate 通过 |

首版验收 `20261222-172449` 也走通了同一终态；修复后的 `workspace-v2` 是最终验收结果。最终复审后的补丁没有改变绑定摘要（`b39ab2c0...`），重新生成中英文报告并 `validate=true`。验收还实际发现了一个无害输入问题：日志耗时最初写成浮点 `365.098`，被现有 schema 明确拒绝（`duration_ms` 必须整数）；按 schema 修正为 365 后归档成功。这属于夹具编写错误，不是代码缺陷。

## 3. 边界与结论

- 正向验收证明完整材料可以经 `dqm-v1` 进入原矩阵、写出资格摘要、报告并可重验；不证明某个真实漏洞成立。
- 首轮校准的 83.33% / 一次严重误判仍记录为未通过；九项实现修复不能当作校准通过或审查可靠性提升的因果证据。
- 初轮独立审查覆盖实现主要路径，成功复审确认其九项修复闭合并报告四项残余；`6131a40` 的四项修复再由同一复审者确认闭合。它属于同一审查者复核，不是另请一组独立合规审计；没有强制进程隔离或外部环境泛化。未自动合并、推送或打标签。
- 中间提交之间没有持久化的绑定算法版本字段。预发布期若使用过较早 DQM 试验运行，需按 §1.2 重算裁决/报告；正式合并后若再改变摘要算法，应先设计版本兼容再发布。
- 夹具、原始日志和裁决在工作树外保留；仓库只提交修复、测试和本说明。可复跑的回归在 `tests/test_quality_review_regressions.py`。
