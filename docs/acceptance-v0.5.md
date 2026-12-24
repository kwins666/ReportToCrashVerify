# v0.5.0-rc.1 本地阶段验收与未完成门禁

2026-12-24 · 分支 `feature/v0.5.0-portable` · 状态：**§1–3 为历史本地记录，§4 为 Gate 2 分支实测；尚未发布。**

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

- **Debian 12 bookworm 容器（glibc 2.36）** 使用临时包，**Rocky Linux 8.10 容器（glibc 2.28）** 使用干净候选包；Rocky 8 使用 `--network none --read-only`、无系统 Python/pip/uv。旧 Rocky 快照无效，目录完整性以 §4 复验为准。
- 无效参数：exit 2、单 JSON、`BAD_ARGUMENTS`、空 stderr、外部 cwd 无写入、不回退系统 Python。
- `init/status/report --locale zh-CN/validate`：全成功，版本 `0.5.0-rc.1`、`validate` 27 项检查；中文 HTML 含 `证据裁决库 v0.5.0-rc.1`；重复 `report` 返回 `changed=false` 且字节不变。
- 整树迁移至中文/空格路径后复用同一运行：状态/报告/校验成功，HTML 摘要不变。
- 只读程序树 + 只读外部 cwd：新建运行全流程成功；只读输出目录：exit 4、`IO_ERROR`、无写入。
- 清理说明：本地 Docker 容器与临时输出只用于本任务，应在结束后清理；不提交运行快照或大二进制。

## 4. Gate 2：功能分支候选制品（`f854a01`）

[双架构构建](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51554632707)、[原生 x64 暂存探针](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51554632350)、[离线测试](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51554632315) 均通过。Ubuntu Python 3.11 / 3.14 各 1,569 项，跳过 2 项。下载 Actions bundle 后再次核验两份归档、`SHA256SUMS` 和[三项来源绑定](https://github.com/kwins666/ReportToCrashVerify/attestations/86281460)，均通过。分支制品不是不可变 Release。

| 目标 | 字节 | SHA-256 |
|---|---:|---|
| linux-arm64 | 53,777,341 | `bbbee762be2be4d35c95ac19bf3fc9da784e92faddfde7514907838c264c697d` |
| linux-x64 | 68,980,482 | `f5a412d1fbf141ba37114258f2f525b283108841f9975c4a10b819393643176d` |

**证据更正：** 早期 Rocky 8 驱动依赖镜像内不存在的 `find`，管道未传播错误，旧的程序树/运行树摘要实际为空输入摘要，不作为目录不变的证据。旧 CLI 退出码不受影响。Debian 2.36 测试为早期临时包，不作为 `5187b8e` 或 `f854a01` 的复验。

用新 [实包验收脚本](../tools/portable_smoke.py) 在原生 ARM64 对上述下载包复验：Rocky 8 镜像索引 `sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732`，内核 `6.8.0-117-generic`，glibc 2.28，无系统 Python/pip/uv，禁网、只读根、非 root。16 次调用全部符合预期，包含迁移、中文报告、只读树与失败路径。改用 `pipefail` 和排序 tar（忽略 mtime）比较非空快照，程序树 `2a25502a…75cf9`、输出树 `12475360…262ba` 前后一致。两架构解包后均通过离线更新预检；这不代表执行了 x64 包。新增 CI 实包步骤尚未在远端执行。

## 5. 尚未满足的发布门禁

| 门禁 | 状态 |
|---|---|
| `linux-x64` 原生运行（含 glibc 2.28） | **NOT_RUN**（本地无原生 x64；待 P5 runner/P6 验收） |
| 最终提交的 Linux 双架构构建与独立验证 | 分支通过；正式发布提交须重跑 |
| 最终资产 SLSA attestation + `SHA256SUMS` 验证 | 分支通过；不得沿用分支摘要作为正式发布摘要 |
| 启用并验证 immutable releases / `gh release verify` | **BLOCKED**（需仓库管理员启用并 Gate 3 实测） |
| DSH 真实宿主发现/使用/移动/卸载 | **NOT_RUN**（须隔离 DSH profile/HOME；容器与单元测试不替代） |
| Claude Code / Codex 实测 | **NOT_RUN**（仅兼容目标，不称已支持） |
| 第三方许可告知负责人/法务复核 | **待复核**（生成器/镜像通过不等于法务确认；`third_party_notices_complete=false`） |
| RC 预发布与 `v0.5.0` 稳定版 | **未创建**（先 rc 后稳定，Gate 2/3 单独确认） |

下一步：经授权推送新增实包验收步骤，补原生 x64 和隔离 Linux DSH 宿主验收。当前 Docker 引擎为 aarch64，本机 macOS 桌面会话不替代 Linux 宿主。PR、合并和发布均须另行授权。
