# v0.4 试行交付说明：DQM v1 证据质量门禁

状态：**候选，未合并、未发布、未打标签。**  
分支：`feature/v0.4-verification-quality`  
交付点：`6131a40`（代码、测试；随后提交仅补交付与迁移文档）；此前试评与校准文档见对应提交。

本说明区分三件事：功能实现已验证、判据校准有限通过、真实漏洞证据尚不完整。三者不能相互替代。

## 1. 这个版本提供什么

新增显式启用的 Driver 质量模型 DQM v1：

- `rtc init --quality-policy dqm-v1` 新建固定策略的运行；未指定时仍走旧规则，已有运行不自动迁移。
- 先由 Driver Reviewer 给出 Q01–Q06 工程意见，再由独立实验审查补充 Q07–Q15；程序校验引用、摘要、Driver bundle、工程原件及条目完整性。
- 确定性计算 `profile` 与 `eligibility`；`UNKNOWN` 不是 `FAIL`。分析材料不足时停在复核或缺口，不把缺失当违约。
- 资格摘要进入最终裁决和报告投影，只公开策略、画像、资格、稳定原因码和输入绑定摘要，不公开原始理由、材料路径或身份。
- 被排除的动态证据不能进入原矩阵，也不能抹掉原有静态意见、冲突或复核触发；复核绑定当前证据，替换后必须重新复核。
- 质量缺口会出现在 `verdict` 的 `missing_info`，如 `QUALITY_Q01_UNKNOWN`，用户不必先打开归档内部才能知道缺什么。
- 固定策略同时锚定到运行状态，避免只改元数据/清单就把运行降成旧规则。

出口与行为：`ELIGIBLE` 进入原有矩阵；`REVIEW_REQUIRED` 不写终态，一次独立复核仍不解则 `INCONCLUSIVE/NONE`；`EXCLUDED` 屏蔽动态证据而保留静态意见；没有有效动态分支时不虚构画像。

## 2. 最小使用方式

```bash
rtc init --quality-policy dqm-v1 --project <project> --output <workspace>
# 按既有流程 import 报告、归档静态证据与 DQM 动态证据
rtc verdict FIND-001 --project <project> --output <workspace>
rtc validate --project <project> --output <workspace>
rtc report --project <project> --output <workspace>
```

完整的 Q01–Q15 契约、Driver bundle、零字节观察和复核绑定说明见 [design-v0.4.md](design-v0.4.md) §4 与 [usage.md](usage.md) “v0.4 DQM v1 quality trial”。不要把测试夹具、校准私有答案或 Case-001 的历史裁决复制进新运行。

## 3. 验收证据

| 项 | 结果 | 说明 |
|---|---|---|
| 全量自动化测试 | 1432 通过，1 项既有跳过 | 较开始前新增了质量规则、集成与审查回归；旧流程仍通过 |
| Case-001 真实历史试评 | `INSUFFICIENT_EVIDENCE / REVIEW_REQUIRED` → 独立复核后 `INCONCLUSIVE / NONE` | 说明不足证据不会自动确认，路径记录实际缺口 |
| 无害正向夹具 | `QUALIFIED / ELIGIBLE` → `CONFIRMED / DYNAMIC_ONLY`，`validate=true` | 真实编译、三次运行、完整摘要、报告、幂等与重验通过 |
| 首轮九项判据校准 | **未通过**：明确项三路全对 5/6（83.3%），严重误判 1 | 原结果保留，不修改答案 |
| 澄清后三项定向复测 | Q01 三路 `UNKNOWN`；Q05、Q06 三路 `FAIL`；严重误判 0 | 只证明定向边界改善；Q05/Q06 复用同一源码，不是独立新样本 |
| 独立代码审查 | 初轮 9 个问题；成功复审确认这些闭合，另报 1 medium + 3 low 残余并已修复 | 两次中途复审因 `AUTH 401` 无结果；成功后四项补丁尚无再次独立确认，详见验收记录 |

详细依据：[quality-pilot-case001.md](quality-pilot-case001.md)、[quality-acceptance-v0.4.md](quality-acceptance-v0.4.md)、[2026-12-22-dqm-calibration.md](plans/2026-12-22-dqm-calibration.md)。

## 4. 已知限制

- **首轮判据校准未通过。** 这套指标尚未证明对所有真实材料、所有审查者或其它模型稳定。R1 的一次严重误判（Q05 的 `FAIL→PASS`）不能被 R2 的定向通过覆盖。
- **没有完整九项正向真实案例。** 无害夹具只证明完整合格证据能走通工作流；Case-001 只有历史材料，停在证据不足，不代表报告是误报。
- **独立代码复审为同一审查者的两轮复核。** 初轮九项、成功复审四项及 `6131a40` 的后续确认均有具体回归；这不是另请一组审查者的独立合规审计，不能把 Lead 的复现和 1432 项测试当作额外独立确认。
- **摘要与权限边界。** `binding_sha256` 与归档清单可检测改动；固定策略锚定在本地状态，不是对同用户任意改写全部工作区文件的密码学防篡改边界。复核隔离是宿主/上下文职责，不由自报布尔证明。
- **预发布中间提交之间的绑定迁移。** `6131a40` 将全部已归档引用纳入绑定摘要，早于它的 DQM 试验裁决可能重算不一致。此分支尚未合并发布；旧试验运行用当前代码依序重跑 `rtc verdict`、`rtc report`，再 `rtc validate`。不声明跨中间提交的自动兼容。
- **校准材料局限。** 真实材料主要来自同一个 Driver；第二轮 Q05/Q06 复用了源码。没有可用 reserve 独立样本。
- 未自动迁移旧运行，未改默认策略；升级路径是显式新建试点运行。

## 5. 交付包清单

- 实现与运行策略：`skills/report-to-crash-verify/scripts/driver_quality.py`、`cli_review.py`、`run_store.py`、`state.py`、`cli_reports.py`
- schema 与角色：`schemas/evidence.schema.json`、`agents/driver-reviewer.md`
- 回归：`tests/test_quality_integration.py`、`tests/test_quality_review_regressions.py`
- 设计/说明：`design-v0.4.md`、`usage.md`、`quality-acceptance-v0.4.md`
- 私有校准运行与被测夹具：`/tmp/dqm-calibration-20261222`、`/tmp/dqm-positive-acceptance-20261222`，不进入安装包

## 6. 发布前检查点

1. 在认证恢复后完成当前提交的独立复审，并回写结论；若出现高/中严重度问题，先修复再验。
   - 实际状态：当前 `6131a40` 的四项复审残余已由原审查者只读确认闭合；其随后提出的预发布绑定迁移问题按上节处理并实测迁移命令，未再独立复验文档迁移步骤。
2. 向使用者说明启用方式是 opt-in，只要 `REVIEW_REQUIRED` 或 `INCONCLUSIVE` 就不等于漏洞确认。
3. 决定合并或发布由负责人作出；当前交付不自动合并、推送、打标签，也不替代新的真实漏洞取证。
