# v0.5.0-rc.1 分支验收与未完成门禁

2026-12-25 · `feature/v0.5.0-portable` · **最新五资产候选验收见 §8.4：`99e46c9` 构建、源码备份包及五项来源证明通过；项目定位为个人学习项目，不要求正式许可签核或外部法律复核，尚未合并或发布。** 不同提交的证据分别记录，后续文档提交不改变已验证的制品身份。

分支制品不替代正式发布提交的重建、attestation、immutable Release、DSH 真实宿主或负责人对许可告知的复核。另见 [PR 草稿及审查清单](pr-draft-v0.5.md)。

## 1. 干净提交与实现范围

本地干净验证提交：`5187b8e`（包含 `2b466ce` 契约收窄、`647aff8` 许可镜像/构建器/启动器、`9d8b68a` 精简入口与 `0.5.0-rc.1` 版本、`bab9c2b` 权限归一化、`95caaaa` 归档检查器/发布 workflow、`5187b8e` 双语文档与决策）。

- 正式输入仅 `linux-arm64`/`linux-x64`，glibc ≥ 2.28；删除 Darwin 目标/锁，历史探针证据保留在 [portable-feasibility-v0.5.md](portable-feasibility-v0.5.md)。
- `bin/rtc` 从自身包根启动内置 CPython 3.14.11；`portable.json` 校验 schema/版本/目标并记录成员摘要；`_stage_skill` 排除 `execution_jobs.py`，运行原生文件权限归一化。
- 许可：固定上游 25 文本入仓；生成器/构建器真实产出 54 文件、254,567 B、52 唯一内容、20 条原位映射；告知非法律意见，复核未完成。
- 文档：`SKILL.md` 149 行 + 6 个按需参考页；旧六页契约保留且命令迁移到便携 `"$RTC"`；README/usage 中英双语；`messages.json` 覆盖全部错误码人读解释，不翻译 JSON/枚举。
- 发布流水线：`release-build.yml` 仅 Linux 原生 runner 构建、独立检查、生成/验证 attestation 与 `SHA256SUMS`；不自动打标签/发布。该阶段尚未远端执行，后续结果见 §4、§5、§8。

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

用新 [实包验收脚本](../tools/portable_smoke.py) 在原生 ARM64 对上述下载包复验：Rocky 8 镜像索引 `sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732`，内核 `6.8.0-117-generic`，glibc 2.28，无系统 Python/pip/uv，禁网、只读根、非 root。16 次调用全部符合预期，包含迁移、中文报告、只读树与失败路径。改用 `pipefail` 和排序 tar（忽略 mtime）比较非空快照，程序树 `2a25502a…75cf9`、输出树 `12475360…262ba` 前后一致。两架构解包后均通过离线更新预检；这不代表执行了 x64 包。该次尚未执行双架构实包步骤，后续见 §5、§8。

## 5. Gate 2：原生双架构实包（`66591585d95dd4f6e236affe2acbbc42398ad995`）

[构建与实包验收](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51575079425)在 ARM64 与 x64 托管 runner 分别运行同一固定 Rocky 8 镜像索引。两端均为内核 `7.0.0-1020-azure`、glibc 2.28，非 root、禁网、只读根，无系统 Python/pip/uv。每端 16 次 CLI 调用均符合预期，包含 27 项校验、中文报告幂等、移动后数据不变、只读程序树新运行与只读输出 `IO_ERROR`。两端的程序树和输出树快照均非空且比对通过。

| 目标 / 实测机器 | 字节 | SHA-256 |
|---|---:|---|
| linux-arm64 / aarch64 | 53,777,513 | `a0509934a0d5680e2f064aac9081666e025bc7299442a003b39e6cb9cd44a4d4` |
| linux-x64 / x86_64 | 68,981,013 | `ea795a8104650b93544b2d6c1502bd6d623dea67c2f4f5a08af6a92727eeb48b` |

[离线回归](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51575079465)：Ubuntu Python 3.11 与 3.14 各 1,579 项，均通过，分别跳过 2 项。下载 Actions 制品 `17764390484` 后复核了两包摘要和[两包及 SHA256SUMS 的 SLSA 证明](https://github.com/kwins666/ReportToCrashVerify/attestations/86325155)。不等同于已发布资产。

## 6. 隔离 Linux DSH：发现与移动通过，对话阻塞

使用 §5 的 ARM64 下载包。官方 npm `@deepseek-ai/dsh@0.3.0-rc.5`，Node 24.24.0，Linux ARM64 Debian bookworm。安装时禁用 npm 生命周期脚本，测试时使用独立容器、普通用户、只读根、断网、临时 HOME 与 DSH_HOME，不挂载个人配置。真实 `sdk` profile 通过 `runProfile` 启动，使用 `ctx.skills.snapshot` 和 `ctx.skills.get`；保持 SDK 输入通道打开至每次取证结束，各次正常退出。不是模拟注册表。

1. 解包至用户 Skills 目录后，仅一个 `filesystem / user-dsh` 命中，用户和模型调用标志均为 true。取得的正文包含 `bin/rtc`。
2. 测试驱动从注册表返回的 `resourceBase.path` **直接**调用 `bin/rtc`，并非模型调度。空白项目 `init/status/report --locale zh-CN/validate` 通过，运行 `20261224-120136`，校验 27 项。
3. 移动整个目录到项目 `.dsh/skills`，重新启动 profile，唯一命中变为 `project-dsh`，正文 SHA-256 仍为 `922e31988c2a610a3eb884f24efe3afe6719cc9f312fa5b3491d6a5830605e7e`。复用运行、重复报告 `changed=false`、27 项校验通过。
4. 将便携目录移出全部扫描根，重启后完整目录中命中数为零。迁移前、迁移后及移出后，输出树排序 tar（忽略 mtime）SHA-256 均为 `395115e3d5b4b5bb47f93d149ac54fbecf8947fabde548e6286ca7fd27d55bc5`。仅证明整目录移除保留外部数据，不代表跨版本升级或热重载通过。
5. 真实 `headless --json` 中英文状态查询说明请求均退出 1，`MISSING_CREDENTIAL`，未获得模型回答。未接入个人凭证或模拟模型。需单独授权的模型环境，补中英文请求、明确命令和真实模型调度验收；本轮未验证跨版本替换。完整宿主门禁仍阻塞。

## 7. 跨版本实测与代码审查（2026-12-25）

在断网 ARM64 Linux 容器内，用临时 HOME、空项目、每版本独立输出根和 §5 候选包内的同一 Python 运行真实标签源码。下表比较同一输出根下所有普通文件的相对路径和 SHA-256；没有在用户工作区写入。程序目录可移动，**不能据此推断运行工作区可随意改路径**。复制到别的输出路径后复用会返回 `STATE_CONFLICT`。

| 来源 | 观察结果 |
|---|---|
| `v0.2.0` (`2af9f7e`) | 原版生成默认报告且原版校验通过；原版不支持 `--locale zh-CN`。RC 和演练版 `status` 成功，`validate` 返回 3，旧 `summary.md`、`summary.html` 为 `REPORT_STALE`，读取未改字节。单独演练显式重新渲染会更新报告及清单并新增中文页，标题 `v0.3`；不能视作无损验证。 |
| `v0.4.0-rc.1` (`6d03410`)、`v0.4.0` (`3950a82`) | 真实旧 CLI 分别生成中文报告；RC、演练版及回滚后 `status`、`validate` 均通过，重复报告 `changed=false`，已存页眉和文件字节不变。 |
| `0.5.0-rc.1` → 演练 `0.5.0` → 原 RC | 从临时源码副本仅改变 `RTC_VERSION` 并重建程序包，明确 `source_clean=false`，不是正式稳定包。整目录备份、替换、回滚；运行 `20261225-015357` 和 `20261225-015402` 的版本、页眉分别保持 RC 和稳定版本值，双向复用及报告字节比对通过。 |

此次验证针对程序替换与历史数据，未连接真实稳定版 Release，也不是 DSH 模型调度。独立审查发现的两个错标问题已通过负例复现：构建器曾允许 RC 代码配稳定包标签，旧安装器曾允许将便携源码登记为 0.4.0。现在二者在生成归档或更改安装前校验源码版本。新增双向 CLI 测试覆盖旧页眉与整个输出目录的字节比对。

另以 `git archive` 分别导出以上三个旧标签的原始安装脚本、工具、依赖清单和 Skill，在三个临时 HOME 使用模拟依赖后端安装。各自清单与已装源码版本一致；当前分支 `--doctor` 及拒绝便携源码升级后，原 HOME 快照（含文件摘要、模式、时间戳）不变。前两者用 `v0.4.0` 标签升级后保留安装 ID，三者均可用当前分支卸载。该项验证真实标签安装器的归属与事务，不证明真实依赖下载或旧宿主加载。

## 8. 修复前分支候选验收与综合审查（2026-12-25）

审查基线 `3950a82fdaef372a0b0756e199c10c922069b395` → [cdea4657784621abce40b96b8fcd1c718fa4c3d8](https://github.com/kwins666/ReportToCrashVerify/tree/cdea4657784621abce40b96b8fcd1c718fa4c3d8)。范围为 24 个提交、89 个文件；最后一个为空触发提交。两份归档的 `source_clean=true`，版本为 `0.5.0-rc.1`。以下摘要**仅用于辨认本次 CI 制品**。

| [Actions 制品 17817817940](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027246/artifacts/17817817940) 内文件 | 字节 | SHA-256 |
|---|---:|---|
| `rtc-0.5.0-rc.1-linux-arm64.tar.gz` | 53,781,036 | `0ede36a845c8a322241b7da8ea0357f4f36b317ce35a955bda45e7752d4d34f9` |
| `rtc-0.5.0-rc.1-linux-x64.tar.gz` | 68,986,844 | `ef08cdc9ab2eb4621765dc8050abcf9a0a16330e25951d8219861659db3706dd` |
| `SHA256SUMS` | 198 | `9e21204e193cab312e31f781b6cf51179e3b46114afab60b309ab0f0cf7b516d` |

- [构建 51709027246](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027246)：[ARM64](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027246/job/159848453351) 与 [x64](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027246/job/159848452894) 原生构建、独立检查及 Rocky 8 离线实包步骤通过；[汇总与证明](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027246/job/159849112668)通过。Actions 制品保留期 30 天，不是正式下载源。
- [离线测试 51709027204](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027204)：Ubuntu Python 3.11（340.717 秒）及 3.14（461.864 秒）各 `Ran 1586 tests`，各 `OK (skipped=2)`。这是同一套测试的两个环境，不累计为不同用例。
- 本地下载后三文件均通过[来源证明](https://github.com/kwins666/ReportToCrashVerify/attestations/86594270)验证：限定本仓库、`release-build.yml`、该提交、SLSA v1、禁止自托管 runner。证明中的运行编号为 `51709027246/attempts/1`，三个 subject 的摘要与本地各文件一致。两份归档独立检查及校验清单比对通过。
- 每包 54 份许可镜像。`THIRD_PARTY_NOTICES` 第 5 节使用本次提交链接，两包各五项摘要均与此前保存的源码输入一致。提交树及告知正文匿名取用成功；不等于全部来源永久可用，也不等于许可签核。§6 DSH 和 §7 升级演练未对本次制品重跑。

**审查结论：暂不合并。** 双语 README 在普通 Bash 中整块执行时，校验失败或目标已存在仍会走到 `tar`。在临时 HOME 用替身命令做两种场景、两种语言共四次验证，均记录了解包请求，未实际解包。另核实 `check_portable_inputs.py --contract-only` 当前通过但 `metadata_ready=false`：原生 runner 和告知组装的历史状态已落后于本次证据，许可签核仍未完成。发布矩阵没有强制运行此完整契约检查。详见 [审查清单](pr-draft-v0.5.md)。

### 8.1 本地修复复核（不属于上述 CI 结果）

- 双语快速安装整块执行时验证 Release 和三项资产，错误即停；目标为已有目录或悬空链接时拒绝解包。断网 Linux 容器使用 §8 下载包，替代 `gh` 和架构选择，实际运行 GNU 校验、解压和不覆盖移动；两种架构均完成首次安装，再次运行拒绝替换。未执行 x64 二进制，未验证正式 Release。
- 发布矩阵在下载前执行 `--contract-only`，直接依赖漂移测试返回非零。两架构原生 runner 状态据 §8 更新；`metadata_ready=false` 仍反映待完成的签名/发布验证及许可告知复核。
- 升级预检仅对已安装目录允许明确登记的历史运行时组合。模拟新版本固定值时，原目录可检查、原包不能冒充新候选；未登记组合或本地文件改动在查询前被拒绝。旧安装、RC 与稳定版演练夹具均显式设置并核对版本。
- 本地完整离线回归 `Ran 1592 tests in 344.138s`，`OK (skipped=1)`；文档与安装示例复测 31 项通过。二次独立静态审查未发现上述四项的新阻塞问题，远端结果见下节。

### 8.2 修复后双架构验收（2026-12-25）

修复提交 `a99a918`，空触发提交 [bb6cb170a85c80148f540dfb845ed1592ebd1806](https://github.com/kwins666/ReportToCrashVerify/tree/bb6cb170a85c80148f540dfb845ed1592ebd1806)。以下均为 `0.5.0-rc.1` 功能分支证据，**不是正式 Release 摘要**。

| [Actions 制品 17820239633](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51714411490/artifacts/17820239633) 内文件 | 字节 | SHA-256 |
|---|---:|---|
| `rtc-0.5.0-rc.1-linux-arm64.tar.gz` | 53,781,069 | `84e57315e1689fa54473d21d47011d33c9aa4e221c9fa8c1d4288d126bf53121` |
| `rtc-0.5.0-rc.1-linux-x64.tar.gz` | 68,986,855 | `db7df32c6833bac6651519664a671b8cef59645c8a496bf9f3ca732682dd5ca8` |
| `SHA256SUMS` | 198 | `58fa111c9f0d178a0cf3e87746cbde4c32fa053ff24058912bb749074887a0a7` |

- [双架构构建](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51714411490)：两个原生 runner 均在下载前通过 `--contract-only`。aarch64 和 x86_64 分别在 Rocky 8、glibc 2.28、内核 `7.0.0-1020-azure` 上完成 16 次离线调用，包含预期失败路径。另有 [x64 原生探针](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51714411465) 通过。
- [完整离线测试](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51714411473)：Python 3.11（446.875 秒）和 3.14（437.493 秒）各运行 1,592 项，均 `OK (skipped=2)`。
- 首次下载中断后重新下载，外层 ZIP 摘要与 GitHub 元数据一致。三份资产分别通过[来源证明](https://github.com/kwins666/ReportToCrashVerify/attestations/86604068)核验，绑定本仓库、构建工作流、上述提交、托管 runner 和本次运行。两包摘要与原生测试日志、校验清单及证明一致，独立归档检查通过，均为 `source_clean=true`、54 份许可镜像。每包第 5 节所列五份源码均与本地留存输入匹配；提交树及告知正文可匿名访问。
- 以上结果覆盖 §8.1 的修复，不替代 §6 的真实宿主验收、正式升级测试或 §9 发布门禁。后续 PR 的文档提交及其检查结果须按各自提交识别。

### 8.3 PR 后续检查与源码备份工具（历史证据）

- [PR #5](https://github.com/kwins666/ReportToCrashVerify/pull/5) 的文档提交 `80e0cd2` 触发两轮离线测试，四个环境任务（Python 3.11/3.14）均成功；对应构建流水线 `51716636334` 按预期跳过（文档提交不含候选构建标记）。该提交不修改已验收的 `bb6cb17` 包字节。提交 `2faaf9c` 的[离线运行 51742989547](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51742989547)与[另一轮离线运行 51742993540](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51742993540)两组 Python 环境均成功；对应构建同样按预期跳过。
- 本地新增离线备份工具 `tools/source_kit.py` 与 10 项测试，把 certifi Git 标签首选形式补入第三方源码备用包；校验加固提交 `60107b1` 后完整离线回归 `Ran 1602 tests in 345.747s`，`OK (skipped=1)`。本地演示包 63,240,300 B、SHA-256 `e0a38552d2d33bb39764974c6905a3f6fa4b7a225e1b2fc621a798871d5caf97`，复建字节一致，断网 Linux 检查、包内八文件哈希、篡改及截断拒绝通过。未发布该包或改动 Release 资产契约。
- 第三方许可材料按个人学习项目保留为工程留档：已提供[certifi 来源证据](portable-licensing-v0.5.md)、完整许可镜像与[轻量记录](license-review-record-v0.5.md)。不要求正式签核或外部法律复核；`third_party_notices_complete=false` 仅表示未作正式法务确认，不作为当前个人学习项目发布阻塞项，也不对外宣称法律合规。

### 8.4 五资产发布契约验收（2026-12-25，最新候选 `99e46c9`）

- 审查/交付提交 `99e46c9bbbdd592ecf1b888d4bc225ba420fb760`。[双架构构建 51748800955](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800955)成功：两个原生 runner 各在 Rocky 8、glibc 2.28、内核 `7.0.0-1020-azure` 完成 16 次调用及预期失败路径；`source-kit` 任务 33 秒；最终汇总/证明 40 秒。源码输入获取日志显示 6 个文件、63,419,065 B。
- [完整离线测试 51748800903](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800903)：Python 3.11 与 3.14 各 `Ran 1609 tests`，均 `OK (skipped=2)`（384.560/534.157 秒）。本地同代码完整回归 `Ran 1609 tests in 339.166s`，`OK (skipped=1)`；包含 10 项源码备份测试与五资产契约测试。
- 首次五资产尝试 `51748338260`（`b75ef0d`）中两架构构建、源码包任务均成功，但在 finalize 的证明核验步骤因缺少 `RTC_VERSION` 环境变量失败（`unbound variable`）。修复提交 `99e46c9` 为该步骤显式提供 `needs.build.outputs.version` 并加入回归测试；**失败运行未产出可验收的最终包，未沿用其资产或结果。**
- 最终契约：`build` 仍只构建各架构归档；`source-kit` 获取固定六项源码、构建/检查源码包并上传；`finalize` 在四个原始文件就绪后生成仅含两架构归档的 `SHA256SUMS`（最终五个文件），核验源码包及其 sidecar，对 `dist/*` 五文件生成和验证 SLSA 证明。源码包与 sidecar 不进入 `SHA256SUMS`，安装步骤不要求下载源码。升级工具要求 Release 具备对应源码包及 sidecar 资产元数据，但不下载它们。

[Actions 制品 17834636107](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800955/artifacts/17834636107)（外层 ZIP 184,989,508 B，SHA-256 `35defba33158e15d0e3f3fad9b45b7c0e1cfc8fd4e1c966cb0daffeaecb4540e`）包含以下五个文件，均匹配[公开 SLSA 证明 86665855](https://github.com/kwins666/ReportToCrashVerify/attestations/86665855)的五个 subject：

| 文件 | 字节 | SHA-256 |
|---|---:|---|
| `rtc-0.5.0-rc.1-linux-arm64.tar.gz` | 53,781,556 | `7fe96aef5932a2e0b2e75e4a43ea3c4c054afbce872b0fb9687f7adbc2ece990` |
| `rtc-0.5.0-rc.1-linux-x64.tar.gz` | 68,988,338 | `9c76c3e3975cc82e03db1e75b720a5a0f8d90061b65e2edf0a375df18efa3133` |
| `rtc-0.5.0-rc.1-source-kit.tar.gz` | 63,240,124 | `452da1fa2252e715852925834e4d2f8b3dc6b7aa6277fe3809f9acdb2772972e` |
| `rtc-0.5.0-rc.1-source-kit.tar.gz.sha256` | 99 | `31552af3f4e1bc0221a56e929bbd7f109c2494ebb2d37d95bdda5a89961bbd48` |
| `SHA256SUMS` | 198 | `1515c14f6b583e077404b0cb3d854f09f883bce75cba510c0bb432c43b61be64` |

- **核验方式说明：** 本轮 Actions bundle 下载过慢，取消后未以其下载内容作本地比对。改按 `99e46c9` 从本地已核验输入和干净源码重建五个文件，大小与摘要均与证明页和两架构 smoke 日志的 `archive_sha256` 一致；对重建的五个文件逐一执行 `gh attestation verify`，全部成功并记录 `51748800955/attempts/1`、仓库、工作流、提交、托管 runner 及各自 subject。
- 两架构归档独立检查通过（`source_clean=true`、54 份许可镜像、4943 成员）；源码包 `source_kit check` 通过（6 项源码、63,419,065 B、`review_status=pending`）。断网只读 Linux ARM64 容器复验外层 sidecar、源码包检查、包内 8 个校验文件、两归档 `SHA256SUMS`；翻转一字节返回 `SHA256_MISMATCH`，截断最后 8 字节返回 `ARCHIVE_INVALID`。
- 新便携包第 5 节的源码告知含可选备份下载说明并更新固定摘要；新源码包包含 certifi 官方标签归档（`2780dc8e…`）。这些是工程/来源证据；个人学习项目不要求正式法律复核，`third_party_notices_complete=false` 仅保留为未作法务确认的记录。

下一步：在 Draft PR 中审阅，完成隔离 Linux DSH 真实宿主验收及负责人许可复核；正式合并、仓库设置、标签、不可变 Release 及源码包发布须另行授权。

### 8.5 报告展示回归（2026-12-25，开发者源码）

以 `35a8204` 为基线，加上本轮展示修正。以下结果不属于 §8.4 的便携包，也不代表 rc.2 已构建。

- `tests.test_report` 与 `tests.test_zreport_zh` 共 96 项通过，无跳过。Node.js 执行英文模板的文本和脚注函数，核对乱序标注、首行未标注、头尾顺序及 19/20 计数。未执行完整浏览器 DOM。
- 合成样例的英文页内锚点、中文总览至详情、详情返回中文总览及转至英文总览的链接均指向实际目标。Markdown 代码块用 `→`，避免显示字面量 `-&gt;`。未改写历史报告；旧输出若被判定为 `REPORT_STALE`，应在保留原件后重新生成。
- **浏览器人工验收：NOT_RUN。** 待离线打开中英文总览，检查筛选、详情开合与键盘焦点、中文返回路径、窄屏长行及打印预览。记录浏览器版本和实际结果，不用脚本检查替代人工验收。

## 9. 尚未满足的发布门禁

| 门禁 | 状态 |
|---|---|
| 最终提交的 Linux 双架构构建与独立验证 | 分支五资产候选通过；正式发布提交须重跑 |
| 最终资产 SLSA attestation + `SHA256SUMS` 验证 | 分支五文件证明通过；不得沿用分支摘要作为正式发布摘要 |
| 启用并验证 immutable releases / `gh release verify` | **BLOCKED**（需仓库管理员启用并 Gate 3 实测） |
| DSH 真实宿主 | **部分通过**：发现、加载、移动、移出后数据保留通过；模型对话暂缓，§7 不代替真实宿主升级 |
| Claude Code / Codex 实测 | **NOT_RUN**（仅兼容目标，不称已支持） |
| 第三方许可材料 | **个人学习项目轻量留档**：54 份许可镜像、源码取得说明和六项源码包已备；不要求正式签核/外部法律复核，见[记录](license-review-record-v0.5.md)。`third_party_notices_complete=false`，不宣称法律合规，不作为个人学习项目阻塞项 |
| RC 预发布与 `v0.5.0` 稳定版 | **未创建**（先 rc 后稳定，Gate 2/3 单独确认） |
