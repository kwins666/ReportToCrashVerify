# v0.5.0 设计：Portable Agent Skill（Linux-first）

2026-12-24 · 定稿基线 `v0.4.0`（`3950a82`）。本文是设计决定与实现边界，不是发布授权；[实施计划](plans/2026-12-24-v0.5.0-portable.md)按 Gate 1 本地实现、Gate 2 推送/PR、Gate 3 标签/发布执行。

## 1. 用户承诺与正式范围

开发者从官方 GitHub Release 下载匹配架构的归档，解压出 `report-to-crash-verify/` 目录，放入宿主的 Skills 目录并刷新；无需系统 Python、pip、uv 或专用安装器。默认离线，使用本地内置运行时；仅用户主动查询升级时访问官方 Release 元数据。

- **正式支持**：Linux ARM64（`linux-arm64`）与 Linux x86_64（`linux-x64`），glibc **≥ 2.28**；明确的承诺范围是 Linux glibc 系统。
- **明确不支持**：musl/Alpine 等其他 libc、Windows；不做回退式兼容宣称。
- **macOS（v0.5.0 暂停）**：不发布预构建包，不列为正式支持矩阵；保留开发者源码路径说明（自备 Python ≥3.11 与依赖），不承诺复制即用；未来具备 Apple 签名/公证条件时可另开版本重新评审恢复。
- **宿主**：DSH 完成真实宿主验收后才称“已验收支持”；Claude Code、Codex 保留标准 Agent Skills 兼容目标，未实测前明确标为未验收，不写“已支持”。
- **交互**：单一 Skill 入口 `report-to-crash-verify`，简称 `rtc` 仅用于 CLI/对话；自然语言为主、明确命令为辅、首次使用自适应引导、中英文完整支持。

核心能力不变：离线证据复核 CLI、结构化记录、保守裁决、断点恢复、JSON/Markdown/离线 HTML（含中文）。默认仍不联网、无遥测、不执行目标程序、不扫描新漏洞；DQM v1 保持**实验性 opt-in**及既有验收限制。控制器仍是开发功能，不随便携包分发生产隔离承诺；`execution_jobs.py` 等控制器侧库不进入发行包。

## 2. 发行包结构与运行时

每个架构一个 `rtc-v0.5.0-<target>.tar.gz`（候选期为 `v0.5.0-rc.1` 对应名称），归档唯一顶层目录：

```text
report-to-crash-verify/
├── SKILL.md                      # 精简入口；按需加载 references/、agents/
├── VERSION  LICENSE  NOTICE
├── THIRD_PARTY_NOTICES  licenses/INDEX.json  licenses/...  # 完整许可告知镜像
├── portable.json                 # schema、产品版本、目标平台、成员/摘要清单
├── bin/rtc                       # POSIX sh 启动器，不要求全局 PATH 安装
├── runtime/python/               # CPython 3.14.11 + 完整标准库 + 已锁依赖
├── agents/ config/ references/ schemas/ scripts/ templates/
```

构建时只接收固定输入并生成新目录：不提交解释器、wheel、缓存或成品；不复制测试、`bench/`、`.git/`、`tools/`、控制器、私有记录或真实 HOME。保留 pip 与完整标准库（实测 pip+ensurepip 只占 Linux x64 未压缩运行时约 3.5%，不值得变更许可与验证成本）。脚本允许清单包含 CLI 及安全依赖；排除 `execution_jobs.py` 等控制器侧库，并对其余模块验证独立树导入。

固定运行时 `astral-sh/python-build-standalone` `20261215`（CPython `3.14.11`、`cp314`、glibc 构建），精确资产/大小/sha256 见 [targets.json](../packaging/platforms/targets.json)。六个包闭包：`attrs 26.1.0`、`jsonschema 4.26.0`、`jsonschema-specifications 2025.9.1`、`PyYAML 6.0.5`、`referencing 0.37.0`、`rpds-py 2026.9.1`，按**两个** Linux 目标分别锁定完整哈希 wheel，并从固定 wheel 安装；不访问 `latest` 或在构建时临时解析版本。静态 ELF 最高引用 GLIBC 2.17；官方支持底线定为 glibc 2.28，须在对应环境实测后写验收，不把静态读取当运行通过。

`portable.json` 记录清单格式版本、产品版本、目标、运行时摘要、源提交及成员列表（相对路径、类型、大小、权限/摘要；排除自身），与 Release attestation/外部完整归档摘要互补。外部 SHA256SUMS/attestation 覆盖最终字节。

## 3. 启动、定位与失败边界

- 用户运行 `<skill>/bin/rtc`（直接路径、绝对或相对）；启动器只从自身位置解析包根，不依赖调用者 cwd 或 PATH 中的系统 Python。
- 启动器使用 POSIX sh 可移植写法，拒绝自身为符号链接/不确定路径；检查包内解释器与 `scripts/rtc.py`；以隔离参数 `-I -B`、显式脚本目录执行，保留 `rtc.py` 的 `__main__`/`rtc` 模块别名；原样传递参数、标准流和退出码。
- 禁止回退系统 Python、隐式联网安装依赖、写入包目录或真实 HOME。完全断网的 Linux ARM64 容器已实测；最低 glibc 2.28 和两个 x64 目标的 OS 级断网仍需补证。
- 启动前不可执行时输出固定的简短错误说明并非零退出（不回显参数/环境）；进入 CLI 后严格保持单 JSON envelope、错误码与退出码。`report` 的 `localized_artifacts` 是相对运行目录的引用，调用方拼到 `runs/<run_id>/` 读取。
- 可读性/只读性边界：程序目录只读可运行；只读输出目录失败应返回 `IO_ERROR`（exit 4）且无部分写入。只读性验证不等于对抗性沙箱认证。

旧安装器继续保留并管理其已拥有的 `0.2.0`、`0.4.0-rc.1`、`0.4.0` 安装，不自动迁移或改动历史运行；便携包不从旧安装清单推断路径，也不在旧受管目录上覆盖。切换使用对应安装器移除旧安装后放置便携版；冲突则停止并给出手动恢复指引。v0.5.0 的安装/升级文档以便携版为主。

## 4. 入口、渐进披露与双语

保留正式名称；单一 Skill 入口，`SKILL.md` 目标 100–150 行，保留用户安全、权限、不可信输入、禁止伪造执行/裁决、DQM 实验性、角色直链等常驻约束。详细命令、配置、报告、排障、升级和兼容安装放 `references/` 现有文档与新增页，链接全部包内可解析；不让精简牺牲约束完整性。`agents/` 角色 briefs 保持按需加载。

英文是 Skill 指令与机器接口维护语言；用户交互优先跟随用户对话语言，界面/README/使用文档提供中英双语，报告沿用 `--locale en|zh-CN`；JSON 字段、状态、错误码、退出码不翻译。自然语言与命令共享同一 CLI。名称唤起给简短自适应引导；明确请求直接执行，缺少必要输入才问；不展示冗长菜单或宣称未验证能力。

## 5. 许可、来源证明与发布

采用用户确认的**完整许可镜像**（非法律意见）：`THIRD_PARTY_NOTICES`（人类可读、固定来源） + `licenses/INDEX.json` + 顶层镜像（上游 25 份根 `LICENSE*`、CPython stdlib `LICENSE.txt`、pip/vendor 22 文件含 `AUTHORS.txt`、六个 Python 包 6 文件，共 54 文件 / 254,567 B；保留运行时原位许可并按哈希映射）；Berkeley DB 源码获取条件、MPL-2.0 范围、CPython 两份不同许可文本及未来移除 pip 需负责人/法务后续复核；`third_party_notices_complete` 只在生成器实测/复核流程完成后更新。

最终发布门禁（详见 [发布信任方案](portable-release-trust-v0.5.md)）：

- 上游固定 runtime 的 SLSA provenance 与 Release 资产关联已实测 4/4；本项目最终制品的 GitHub artifact attestation 须在最终签名字节后生成并验证，`--deny-self-hosted-runners` 只适用于我方托管 runner 产物。
- 启用并实测 GitHub **immutable releases**；发布后 `gh release verify` / `gh release verify-asset` 成功；未启用不得宣称 Release attestation。
- 最终 `SHA256SUMS` 在最终资产确定后生成、随 Release 发布并由 attestation 覆盖；用户先验来源/Release，再验摘要。
- PyYAML 四个 cp314 wheel 无 PyPI provenance 的缺口已接受；以固定锁哈希、我方最终包 attestation 与最终 `SHA256SUMS` 约束，发布说明必须披露；不声称 wheel provenance 全部验证。
- macOS 正式构建与签名/公证不在本版范围；不发布不满足 Gatekeeper 的 macOS 包，不要求用户关闭 Gatekeeper。

发布节奏：先 `v0.5.0-rc.1` 预发布，完成构建、下载、真实 DSH 宿主、glibc 2.28、只读/迁移/失败场景与最终制品验证，再升 `v0.5.0` 稳定版。版本/旧运行：rc 候选记录 `0.5.0-rc.1`，稳定版记录 `0.5.0`；历史 `0.2.0`、`0.4.0-rc.1`、`0.4.0` 运行字节与页眉不改写，旧安装器权限不动。

## 6. 交付门槛

必须分别记录：源码回归与生成器/启动器测试；按锁组装的 Linux ARM64/x64 归档；独立解压验证（顶层、权限、链接、清单、许可、离线运行）；glibc 2.28 环境与 OS 级断网；DSH 真实宿主使用隔离 profile 的安装/发现/执行/卸载；最终资产的 attestation、immutable release、`SHA256SUMS`。模拟容器/CI 不等于真实宿主；未测的宿主或平台不得写成已验证。任何单目标或门禁失败保持 `BLOCKED`，不得用 `contract_valid`/`metadata_ready` 或局部探针替代发布门禁。
