# v0.4.0 正式版交付说明：离线证据复核核心与实验性 DQM v1

状态（2026-12-23）：**`v0.4.0` 正式版。DQM v1 为实验性 opt-in，默认关闭，不属于稳定版的准确率或质量保证。** 参见[更新日志](../CHANGELOG.md)。

来源：`feature/v0.4-verification-quality`（`5421229`）。本地主线合并点 `4bfc116` 与该候选提交的文件树一致。

DQM 证据绑定修正见 `6131a40`。`0.4.0` 将新运行的 CLI、Skill 和新安装清单统一标为 `0.4.0`，不改变存储格式。旧 `0.2.0` 运行保留中文报告的历史 `v0.3` 页眉，已发布的 `0.4.0-rc.1` 运行保留 `v0.4.0-rc.1` 页眉。`0.4.0` 安装器可管理符合原有归属和格式检查的 `0.2.0`、`0.4.0-rc.1` 与 `0.4.0` 清单；升级后请使用 `0.4.0` 安装器卸载。

此前的候选验收中，合并后主线回归通过；首轮完整校准未通过，仅三项定向复测通过。无害夹具的正向结果不改变 Case-001 的证据不足结论。

## 1. 这个版本提供什么

稳定版承诺范围是已经验证的离线复核核心：报告导入、证据归档、保守裁决、断点恢复、JSON/Markdown/离线 HTML（含中文）报告、安装升级兼容与版本化运行边界。DQM v1 是**实验性、显式启用**的可选 Driver 质量模型，不属于稳定版的准确率或质量保证：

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
| `4bfc116` 合并后全量回归 | 共 1432 项，1431 项通过，1 项跳过 | 本机文件系统将 NFC 与 NFD 目录名规范化，无法测试二者独立的情形 |
| Case-001 真实历史试评 | `INSUFFICIENT_EVIDENCE / REVIEW_REQUIRED` → 独立复核后 `INCONCLUSIVE / NONE` | 说明不足证据不会自动确认，路径记录实际缺口 |
| 无害正向夹具 | `QUALIFIED / ELIGIBLE` → `CONFIRMED / DYNAMIC_ONLY`，`validate=true` | 真实编译、三次运行、完整摘要、报告、幂等与重验通过 |
| 首轮九项判据校准 | **未通过**：明确项三路全对 5/6（83.3%），严重误判 1 | 原结果保留，不修改答案 |
| 澄清后三项定向复测 | Q01 三路 `UNKNOWN`；Q05、Q06 三路 `FAIL`；严重误判 0 | 只证明定向边界改善；Q05/Q06 复用同一源码，不是独立新样本 |
| 独立代码审查 | 初轮报告 9 项；复审另报 1 项中等、3 项低严重度问题 | 复审者已确认 `6131a40` 修复后四项；另发现预发布绑定兼容性问题，见下文迁移说明 |

详细依据：[quality-pilot-case001.md](quality-pilot-case001.md)、[quality-acceptance-v0.4.md](quality-acceptance-v0.4.md)、[2026-12-22-dqm-calibration.md](plans/2026-12-22-dqm-calibration.md)。

`v0.4.0` 本地验收（2026-12-23，macOS 本机 Python 3.14.10）：全量回归共 1439 项，1438 项通过、1 项因文件系统规范化 NFC/NFD 目录名跳过、0 项失败。真实 `v0.4.0-rc.1` 标签安装的临时沙箱验证通过只读 `--doctor`、升级到 `0.4.0`、身份保留与卸载；由 RC.1 代码生成的合成运行用新代码重新校验并重渲染后，38 个文件摘要全部不变（`report` 返回 `changed=false`），中文页眉仍为 `v0.4.0-rc.1`。GitHub Actions 的最终合并提交结果在发布后回读，并记录到正式版 Release。

## 4. 已知限制

- **稳定版承诺范围。** `v0.4.0` 对已验证离线复核核心的版本稳定性、兼容性和声明边界负责；不把实验性 DQM v1 的判据校准或准确率纳入稳定承诺。DQM v1 需显式 opt-in，未指定时默认规则不变。
- **首轮判据校准未通过。** 这套指标尚未证明对所有真实材料、所有审查者或其它模型稳定。R1 的一次严重误判（Q05 的 `FAIL→PASS`）不能被 R2 的定向通过覆盖。
- **没有完整九项正向真实案例。** 无害夹具只证明完整合格证据能走通工作流；Case-001 只有历史材料，停在证据不足，不代表报告是误报。
- **独立代码复审为同一审查者的两轮复核。** 初轮九项、成功复审四项及 `6131a40` 的后续确认均有具体回归；这不是另请一组审查者的独立合规审计，不能把 Lead 的复现和 1432 项测试当作额外独立确认。
- **摘要与权限边界。** `binding_sha256` 与归档清单可检测改动；固定策略锚定在本地状态，不是对同用户任意改写全部工作区文件的密码学防篡改边界。复核隔离是宿主/上下文职责，不由自报布尔证明。
- **预发布中间提交之间的绑定迁移。** `6131a40` 将全部已归档引用纳入绑定摘要，早于它的 DQM 试验裁决可能重算不一致。先保留原运行副本，确认差异仅来自绑定规则变更，再按[验收记录 §1.2](quality-acceptance-v0.4.md#12-预发布运行绑定算法的迁移)重算。其他状态冲突不能按此处理。
- **校准材料局限。** 真实材料主要来自同一个 Driver；第二轮 Q05/Q06 复用了源码。没有可用 reserve 独立样本。
- 未自动迁移旧运行，未改默认策略；升级路径是显式新建试点运行。

## 5. 交付包清单

- 实现与运行策略：`skills/report-to-crash-verify/scripts/driver_quality.py`、`cli_review.py`、`run_store.py`、`state.py`、`cli_reports.py`
- schema 与角色：`schemas/evidence.schema.json`、`agents/driver-reviewer.md`
- 回归：`tests/test_quality_integration.py`、`tests/test_quality_review_regressions.py`
- 设计/说明：`design-v0.4.md`、`usage.md`、`quality-acceptance-v0.4.md`
- 私有校准运行与被测夹具：`/tmp/dqm-calibration-20261222`、`/tmp/dqm-positive-acceptance-20261222`，不进入安装包

## 6. 发布前检查点

1. 确认使用者是否保留了早期 DQM 试验运行。迁移步骤已用旧夹具实测，未另行独立复验，不能视作自动兼容。
2. 向使用者说明启用方式是 opt-in，且 DQM v1 为实验性能力；只要 `REVIEW_REQUIRED` 或 `INCONCLUSIVE` 就不等于漏洞确认。
3. 确认发布范围：正式版从 `v0.2.0`（`2af9f7e`）到 `v0.4.0` 最终合并提交，包含 v0.3、v0.4 与发布/CI 基础设施改动，不只是 DQM；最终提交与链接以合并后实际回读为准。
4. 控制器仍是开发功能，日志和工程产物采集尚未完成，详见[控制器验收范围](local-controller.md)。推送、打标签和正式发布需分别确认。
5. 保留 `v0.4.0-rc.1` 的历史预发布记录，不修改其标签或说明；发布 `v0.4.0` 后确认 `/releases/latest` 指向正式版。
