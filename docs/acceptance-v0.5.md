# v0.5.0-rc.1 本地阶段验收与未完成门禁

2026-12-24 · 分支 `feature/v0.5.0-portable` · 状态：**本地 Gate 1 工程验收记录；rc/稳定候选未发布，P5/P6 尚未完成。**

本文记录本地可复验结果，不替代 GitHub 托管原生 runner 的最终构建、attestation、immutable Release、DSH 真实宿主或项目负责人/法务对许可告知的复核。

## 1. 干净提交与实现范围

本地干净验证提交：`5187b8e`（包含 `2b466ce` 契约收窄、`647aff8` 许可镜像/构建器/启动器、`9d8b68a` 精简入口与 `0.5.0-rc.1` 版本、`bab9c2b` 权限归一化、`95caaaa` 归档检查器/发布 workflow、`5187b8e` 双语文档与决策）。

- 正式输入仅 `linux-arm64`/`linux-x64`，glibc ≥ 2.28；删除 Darwin 目标/锁，历史探针证据保留在 [portable-feasibility-v0.5.md](portable-feasibility-v0.5.md)。
- `bin/rtc` 从自身包根启动内置 CPython 3.14.11；`portable.json` 校验 schema/版本/目标并记录成员摘要；`_stage_skill` 排除 `execution_jobs.py`，运行原生文件权限归一化。
- 许可：固定上游 25 文本入仓；生成器/构建器真实产出 54 文件、254,567 B、52 唯一内容、20 条原位映射；告知非法律意见，复核未完成。
- 文档：`SKILL.md` 149 行 + 6 个按需参考页；旧六页契约保留且命令迁移到便携 `"$RTC"`；README/usage 中英双语；`messages.json` 覆盖全部错误码人读解释，不翻译 JSON/枚举。
- 发布流水线：`release-build.yml` 仅 Linux 原生 runner 构建、独立检查、生成/验证 attestation 与 `SHA256SUMS`；不自动打标签/发布。**本轮未推送/未运行。**

## 2. 本地测试与构建

- 本地 macOS Python 3.14.10 全量回归（干净 `5187b8e`）：**Ran 1567 tests in 330.706s — OK（skipped=1）**；跳过为 macOS 文件系统 NFC/NFD 归一化测试。
- 聚焦新增测试均通过：归档检查器 30、工作流 5、许可 7、构建 5、启动器 3、双语 12、文档/输入/探针/版本兼容等（合并运行 157 项及多次子集均 OK）。
- 构建环境：Linux ARM64 容器（Python 3.11.2；源码只读挂载，输入只从校验固定摘要取得，输出仅到容器临时文件系统；本地 macOS APFS 因 terminfo 大小写冲突不直接解包 Linux runtime）。
- 干净候选归档（`source_clean=true`，`version=0.5.0-rc.1`, source commit `5187b8e`）：

| 归档 | 大小 | sha256 | 独立检查 |
|---|---:|---|---|
| `rtc-0.5.0-rc.1-linux-arm64.tar.gz` | 53,777,339 B | `25d1412b662f48941e4d373990911c3a54afa6bdf1f94c08b5e0d86d7a80ef94` | 通过；4,944 成员；54 许可见 `licenses/INDEX.json` |
| `rtc-0.5.0-rc.1-linux-x64.tar.gz` | 68,980,497 B | `be6524145e416a9d4f551eca034650cc84311283b87fad0e6a02988ee1b71b90` | 通过；4,944 成员；54 许可 |

本地归档副本保存于仓库外/本地忽略归档；**它们不是合并后最终构建产物，哈希不写为正式 Release 摘要**。

## 3. 已实测运行场景（Linux ARM64）

- **Debian 12 bookworm 容器（glibc 2.36）** 与 **Rocky Linux 8.10 容器（glibc 2.28）**：干净候选包用真实 `bin/rtc` 测试；Rocky 8 使用 `--network none --read-only`、无系统 Python/pip/uv。
- 无效参数：exit 2、单 JSON、`BAD_ARGUMENTS`、空 stderr、外部 cwd 无写入、不回退系统 Python。
- `init/status/report --locale zh-CN/validate`：全成功，版本 `0.5.0-rc.1`、`validate` 27 项检查；中文 HTML 含 `证据裁决库 v0.5.0-rc.1`；重复 `report` 返回 `changed=false` 且字节不变。
- 整树迁移至中文/空格路径后复用同一运行：状态/报告/校验成功，运行树摘要与 HTML 摘要不变。
- 只读程序树 + 只读外部 cwd：新建运行全流程成功，程序树 5,232 条目保持不变；只读输出目录：exit 4、`IO_ERROR`、无写入。
- 清理说明：本地 Docker 容器与临时输出只用于本任务，应在结束后清理；不提交运行快照或大二进制。

## 4. 尚未满足的发布门禁

| 门禁 | 状态 |
|---|---|
| `linux-x64` 原生运行（含 glibc 2.28） | **NOT_RUN**（本地无原生 x64；待 P5 runner/P6 验收） |
| 最终提交的 Linux 双架构构建与独立验证 | **BLOCKED**（workflow 已写，未推送/运行；须 Gate 2 授权） |
| 最终资产 SLSA attestation + `SHA256SUMS` 验证 | **BLOCKED / NOT_RUN**（待 workflow 实际运行） |
| 启用并验证 immutable releases / `gh release verify` | **BLOCKED**（需仓库管理员启用并 Gate 3 实测） |
| DSH 真实宿主发现/使用/移动/卸载 | **NOT_RUN**（须隔离 DSH profile/HOME；容器与单元测试不替代） |
| Claude Code / Codex 实测 | **NOT_RUN**（仅兼容目标，不称已支持） |
| 第三方许可告知负责人/法务复核 | **待复核**（生成器/镜像通过不等于法务确认；`third_party_notices_complete=false`） |
| RC 预发布与 `v0.5.0` 稳定版 | **未创建**（先 rc 后稳定，Gate 2/3 单独确认） |

下一步顺序：Gate 2 授权后推送当前分支 → P5 运行 Linux 双架构构建/检查/attestation 并记录实际哈希 → 补 `linux-x64` 原生和 DSH 隔离真实宿主验收 → 整理实际结果到本文件/发布说明 → 最终 Gate 3 单独确认后启用/验证 immutable release、发布 rc/稳定版并清理。
