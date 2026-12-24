# v0.5.0 P0/P1 可行性与 Linux 便携构建记录

2026-12-24 · 基线 `v0.4.0`（`3950a82`）· §1–§8 为 P0 实测历史（当时四目标范围）；**最终定稿范围已收窄为 Linux ARM64/x64、glibc ≥ 2.28、无 macOS 预构建包，见 §9 与[设计](design-v0.5.md)**。

**P0 历史结论（当时范围）：`BLOCKED`，尚未通过。** 四个目标的运行时与依赖输入锁定已实测；原生/容器与 GitHub x64 临时探针证据见 §8。该记录保留用于追溯；最终范围缩减后，darwin 的构建输入、签名/公证与预构建主张均退出 v0.5.0。P1 本地实现进展与最新验收状态见 §9；真实宿主验收、最终 attestation/immutable release 等仍在 P5/P6 前保持未完成，不能宣称正式发布就绪。

## 1. 固定运行时来源与摘要

来源为 [astral-sh/python-build-standalone 20261215](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215)，不是可移动的 `latest`。回读 Release id `483916089`，发布提交 `e71e6429170678ded6b7c5033cb9a71254df6260`，`draft=false`、`prerelease=false`、`immutable=true`。

- Python：CPython **3.14.11**，非 freethreaded 的 `install_only` 归档，ABI `cp314`。
- 四个归档已下载到仓库外研究目录，逐个重算 sha256 与字节数，与 GitHub API 的资产 digest/size 一致；未提交二进制。
- 上游固定提交根目录有 25 个 `LICENSE*` 文件（根 `LICENSE` 为 MPL-2.0）；`install_only` 归档不附带完整的上游组件许可集合。见 §5。

| 目标 | 运行时资产文件名 | 字节数 | sha256（API 与本地重算一致） |
|---|---|---:|---|
| `darwin-arm64` | `cpython-3.14.11+20261215-aarch64-apple-darwin-install_only.tar.gz` | 24,283,713 | `1484d8e95022ead98930a7adb668a33f318c23e99ac148b416d8b9c31f37fcd9` |
| `darwin-x64` | `cpython-3.14.11+20261215-x86_64-apple-darwin-install_only.tar.gz` | 24,174,851 | `addf05290dabf0e21a07d7e623529e5beda6df65d1e7b8d3118a04e5862be4c4` |
| `linux-arm64` | `cpython-3.14.11+20261215-aarch64-unknown-linux-gnu-install_only.tar.gz` | 53,047,687 | `5426f31ae33f3ace9fed4fea4a381ba8d2592792778933de9e44ca20e2a1805c` |
| `linux-x64` | `cpython-3.14.11+20261215-x86_64-unknown-linux-gnu-install_only.tar.gz` | 68,364,258 | `a4077fcbc4043af06bde0e6739bacc660dcbacb52d39d0f69287031f6113d018` |

机器可读字段、精确 URL、大小、摘要、工具链 triple、最低平台、runner 与查询结果保存在 [targets.json](../packaging/platforms/targets.json)。

## 2. 平台、ABI、最低系统与静态事实

主机是 macOS 26.4 ARM64；静态检查使用 `file`、`otool`、`codesign`、`spctl`、`readelf` 等；除下面 Task 2 的 `darwin-arm64` 探针外，没有运行新下载的二进制。

| 目标 | triple / 文件类型 | 最低系统或 glibc（静态实测） | 计划原生 runner | 签名/隔离观察 |
|---|---|---|---|---|
| `darwin-arm64` | `aarch64-apple-darwin`；Mach-O arm64 | **macOS 11.0**（`LC_BUILD_VERSION minos 11.0`；72 个 Mach-O 均为 11.0） | `macos-15` | 72 个 Mach-O 全为 ad-hoc/linker-signed，`codesign --verify --strict` 通过但无 Developer ID；`spctl -a` 对 `python3`/`python3.14` **拒绝（rc=3）**；下载物无 quarantine。 |
| `darwin-x64` | `x86_64-apple-darwin`；Mach-O x86_64 | **macOS 10.15**（70 个 Mach-O 均 10.15；cp314 PyYAML wheel 也要求 10.15） | `macos-15-intel` | 解释器未签名；无 Developer ID。 |
| `linux-arm64` | `aarch64-unknown-linux-gnu`；ELF64 aarch64 | **glibc 2.17**（69 个 ELF 与原生 wheel 最高引用 2.17） | `ubuntu-24.04-arm` | ELF 无代码签名；来源证明未做密码学验证。 |
| `linux-x64` | `x86_64-unknown-linux-gnu`；ELF64 x86-64 | **glibc 2.17**（69 个 ELF 最高 2.17；wheel 最高 2.14/2.17） | `ubuntu-24.04` | 同上。 |

实际失败与修正：

- 先按 `macosx_10_13_x86_64` 解析 `darwin-x64` 时，pip 报 `Could not find a version that satisfies the requirement PyYAML==6.0.5 (from versions: 6.0.3)`。核实 cp314 x86_64 的 PyYAML wheel 是 `macosx_10_15_x86_64`，运行时 `minos` 也是 10.15；改为 10.15 后解析成功，未编造兼容 wheel。
- Linux 轮子同时带 `manylinux_2_17` / `manylinux2014` 兼容标签；保留 glibc 2.17 基线，未把单一 `manylinux_2_28` 标签当作提高最低要求。
- `runner_verified` 四目标均为 `false`：仅核对公开文档中的标签与架构，未调度真实 GitHub Actions。
- **Gatekeeper 现状为 FAIL，策略为 BLOCKED：** `spctl -a` 已实际拒绝 ad-hoc 运行时；由于下载物无 `com.apple.quarantine`，带 quarantine 的“首次下载启动”仍为 `NOT_RUN`。不能把 ad-hoc 签名当作可发布的 Developer ID/公证方案。
- 在 macOS 大小写不敏感卷上以 `tarfile` data filter 解包两个 Linux 归档会失败：各有 25 组 / 50 个大小写冲突路径，位于 `share/terminfo`（22 组 symlink+symlink、2 组 file+symlink、1 组 file+file），报 `OSError: [Errno 62] Too many levels of symbolic links`。这是跨平台解包/审计限制，不是 Linux 原生运行结论；Task 10 必须在原生 Linux 或大小写敏感、链接安全的条件下验收 Linux 归档，并在检查器中识别这类冲突。

## 3. 完整依赖闭包与四份锁

直接依赖来自 [requirements.txt](../requirements.txt)：`jsonschema==4.26.0`、`PyYAML==6.0.5`。用 pip 26.2.2 对 Python 3.14 / cp314 做四目标跨平台二进制解析（`--only-binary=:all:`、`--platform`、`--abi cp314`）；四个目标的全部 wheel 均下载并重算 sha256/大小，与 PyPI JSON API 的精确文件记录一致。已下载四目标共 24 个 wheel，未提交二进制。

| 规范化包名 | 版本 | 许可元数据 | 角色 |
|---|---|---|---|
| `attrs` | 26.1.0 | MIT | 传递依赖 |
| `jsonschema` | 4.26.0 | MIT | 直接依赖 |
| `jsonschema-specifications` | 2025.9.1 | MIT | 传递依赖 |
| `pyyaml` | 6.0.5 | MIT | 直接依赖（cp314 原生 wheel） |
| `referencing` | 0.37.0 | MIT | 传递依赖 |
| `rpds-py` | 2026.9.1 | MIT | 传递依赖（cp314 原生 wheel） |

`typing-extensions` 的 marker 为 `python_version < '3.13'`，在目标 3.14 下不生效；未启用 `jsonschema[format]` 等 extras。四目标完整文件名、URL、大小、摘要与许可字段均在 `targets.json` 和锁文件中。

每份锁是 pip requirements 文本：`# target: <id>` 加六行精确 `name==version --hash=sha256:...`，没有未哈希/未固定行，不含 pip。已对四目标分别做隔离 `pip install --dry-run --ignore-installed --no-index --require-hashes --find-links <wheel-dir> --platform <tag> --python-version 3.14 --implementation cp --abi cp314 --target <temp> -r <lock>`，均只解析出上述六包；将 `linux-x64` 锁中 `attrs` 哈希改一位后 pip 退出 1 并报 `THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENT FILE`。这只证明锁定/解析和哈希约束，不代表最终包或真实宿主已安装/加载；四目标的一次性原生/容器探针见 §8。

**真实 `darwin-arm64` 按锁安装（本轮新增）：** 在一次性暂存树中，用真实包内解释器的 pip 执行 `--no-index --only-binary=:all: --require-hashes --no-compile --find-links <arm64-wheel-dir> --target runtime/python/lib/python3.14/site-packages -r packaging/runtime/locks/darwin-arm64.txt`，成功安装上述六包；包内解释器导入 `jsonschema`、`yaml`、`rpds` 成功（3.14.11 arm64）。随后用探针跑无效参数（exit 2 / `BAD_ARGUMENTS`）、`init`、`status`、两次中文 `report`（第二次 `changed=false`）、`validate`（valid，无错误），stderr 为空、外部 cwd 未被写入。产物位于外部 `/tmp` 研究区，未进入仓库；不是最终发行包，也不是三回路的替代证据。

## 4. 输入契约校验与隔离探针

### 4.1 输入契约校验器

[`tools/check_portable_inputs.py`](../tools/check_portable_inputs.py) 是仅用标准库的纯数据校验器。独立复核发现首版可被若干变异绕过；已修复并加失败测试：

- 运行时 `asset/url/size/sha256` 精确绑定 `python.version`、固定 `release_tag`、目标 triple 与固定的大小/摘要；交换 darwin-arm64 与 linux-x64 运行时、改 Python 补丁版或改 release tag 均拒绝。
- 24 个 wheel 的文件名/平台标签、字节数与 sha256 固定在 `EXPECTED_WHEEL_ARTIFACTS`，不能协调改写 size/hash 或把纯 Python wheel 改名成平台轮子；实际 24 个下载文件已逐一重算核对。URL 仍只校验固定主机、规范路径与精确文件名，不固定具体 PyPI 路径；内容完整性由固定 sha256 约束。
- 完整六包闭包固定在 `EXPECTED_PACKAGES`；协调删除 `rpds-py` 或把清单/锁缩为两个直接包均拒绝，不再仅靠同文件自证。
- `minimum_os` / `minimum_glibc` 与 `EXPECTED_PLATFORM_FLOOR` 及轮子标签的版本下界一致性校验；更低承诺或要求更新平台的标签拒绝。
- runner 仅接受四个固定标签（不允许 `*-latest` 或未计划的别名）；wheel URL 必须固定主机、精确文件名、无编码穿越/点段；SPDX 使用显式白名单。
- `main()` 在未解决项非空时默认 **退出 2**（`contract_valid=true`、`metadata_ready=false`）；仅显式 `--contract-only` 返回 0，且仍输出同一未解决项与 `metadata_ready=false`。无效契约退出 1 并输出 `contract_valid=false`、`metadata_ready=false`。CI 不应把 `contract_valid=true` 或 `metadata_ready` 当作 P0 门禁：`metadata_ready` 只是 runner 声明、签名状态、第三方告知声明三个元数据字段的合取，不证明原生探针已执行、来源证明已验证、系统断网已证实或最终包已构建。真实 P0 以本表实测证据为准。

[`tests/test_portable_inputs.py`](../tests/test_portable_inputs.py) 共 37 项，覆盖上述负向变异、固定 wheel 指纹、CLI 退出码与真实仓库契约。TDD 记录：首版实现前 `Ran 20 tests` 出现 22 个断言失败；加固时新增测试先在缺失常量/CLI 参数/未收紧校验下出现失败，完成修复后全绿。校验器仅做静态数据核对，不联网、不执行二进制、不替代构建期内容校验。

### 4.2 隔离启动探针

[`tools/probe_portable.py`](../tools/probe_portable.py) 实现 `invoke(python, entry, cwd, args)`：要求三个绝对路径，用 `-I -B`、显式脚本目录加入 `sys.path[0]`、`runpy.run_path(..., run_name="__main__")` 保留 `rtc.py` 的 `__main__`/`rtc` 别名，隔离 `PATH=/nonexistent`、污染的 `PYTHONHOME`/`PYTHONPATH`，`HOME=cwd`、`LC_ALL=C`；**不调用 `Path.resolve()` 规范化解释器符号链接**，以保留 venv/迁移运行时的 prefix。不继承外部环境、不安装依赖、不回退系统解释器。

[`tests/test_portable_probe.py`](../tests/test_portable_probe.py) 共 8 项，已全绿（最终 `Ran 45 tests in 0.555s — OK` 是 37+8 的合并运行）。有效红灯为 5 failures + 1 error（最初仅测无效参数因惰性导入意外通过，随后增加模块导入/真实命令断言才形成红灯）。覆盖外部 cwd、中文/空格/尾空格路径、恶意 cwd 模块遮蔽、参数保真、隔离/无字节码标志、相对路径拒绝、缺入口、缺启动器、只读目录与只读输出。

## 5. 真实 `darwin-arm64` 探针与证据边界

仓库外研究证据包括下载归档、四平台静态审计、原始/迁移后探针 JSON、TDD 日志及复核附录；未提交 `/tmp` 日志。关键事实：

- 归档：资产 ID `887282134`，24,283,713 bytes，本地与 API sha256 均为 `1484d8e95022ead98930a7adb668a33f318c23e99ac148b416d8b9c31f37fcd9`；解压后约 67 MiB（68,700 KiB），单顶层 `python/`，原始运行时 1,797 个条目。
- 探索性暂存复制（不发布）后总大小约 73,260 KiB / 2,225 条目；其中 Skill 载荷 2,224 条目（2,009 文件、206 目录、9 符号链接），可复算清单 SHA-256 为 `77be265e279cff8755a84c41b37b4b405dbb6ea467647254a409f8a5ae75f295`（生成器/清单在外部证据目录，已独立复算一致）。
- 用真实包内解释器运行：`init` 成功并记录 `versions.rtc == versions.skill == "0.4.0"`、`status` 返回同一 run、`report --locale zh-CN` 生成含 `证据裁决库 v0.4.0` 的离线 HTML、`validate` 返回 `valid=true` 和 27 项检查；`stderr` 为空、外部 cwd 无写入。整棵暂存树迁移到含空格中文路径后再次读取同一运行成功，`report` 返回 `changed=false`，中文 HTML 与运行目录摘要不变（10 个文件 + 4 个目录共 14 项一致）。
- 程序树整体只读且外部 cwd 只读时，已有运行可校验，新建运行仍可完成 `init/status/report zh/validate`；程序树 2,225 条目前后无变化、未新增 `__pycache__`（原始归档自带缓存条目，保留未变）。只读输出目录的 `init` 返回 exit 4、`IO_ERROR / filesystem operation failed`、空 stderr、无写入、无回退系统 Python。这些验证只证明当前用户下的只读行为，不是对抗性隔离证明。
- 模块来源探测：30 个应用脚本模块中 29 个可从独立树导入；`scripts/execution_jobs.py` 因无条件 `from tools.controller...` 报 `ModuleNotFoundError: No module named 'tools'`。它不在正常 CLI 路径中，但被测试和 `tools/controller/local_runtime.py:320` 使用；P1 必须明确排除控制器/开发模块或改为受控可选导入。不能声称全部 30 个脚本独立可用。
- 马赫-O 审计：72 个 Mach-O 全部 ad-hoc/linker-signed，无 Developer ID/TeamIdentifier；`codesign --verify --strict` 与 deep 校验通过；`spctl -a` 拒绝。除 `_tkinter` 使用包内 `@rpath` 的 tcl 库外，无外部非系统动态库；实际 quarantine 首启为 `NOT_RUN`。
- **系统级断网：** macOS 的 `sandbox-exec` 不可用（rc 71），所以 Task 2 的 `darwin-arm64` 探针未证明 OS 级断网，属于 `BLOCKED`；补充的 `linux-arm64` 容器采用 `--network none` 并实测 socket `Network is unreachable`（见 §8）。
- Task 2 当时只有 `darwin-arm64` 执行；`linux-arm64` 已随后在原生 aarch64 容器补证（§8），`darwin-x64`、`linux-x64` 又经 GitHub 托管原生 runner 补证（§8.3）。四目标均已有一次性暂存探针证据，但未生成允许清单发行包、`bin/rtc`、校验和或 Release 资产，未做真实宿主 Skill 发现或完整业务流程。
- 本轮最终本地全量回归：**1484 项，1483 通过、1 跳过（macOS 文件系统 NFC/NFD 归一化）、0 失败**（1439 项基线 + 新增 45 项：37 项输入契约 + 8 项探针）。全量回归覆盖代码，但不替代上面逐目标原生/宿主验收。

## 6. 许可、签名与证明缺口

- **第三方告知未完成（方案见 [许可方案](portable-licensing-v0.5.md)）：** 原始归档按 basename 匹配有 43 个许可/署名类文件（42 个许可文本 + `AUTHORS.txt`；精确 basename 许可 38 个，另有 4 个 `LICENSE.APACHE`/`LICENSE.BSD` 变体）；`darwin-arm64` 按锁安装后的暂存运行时实测为 49 个（48 许可文本 + `AUTHORS.txt`；精确 basename 44 个）。固定上游提交另有 **25 个根 `LICENSE*`、158,924 B，归档未包含**，需补入。推荐镜像 54 文件 / 254,567 B；`third_party_notices_complete` 仍为 `false`，Berkeley DB、MPL-2.0、CPython 两份不同文本、pip 裁剪等需负责人/法务复核，非法律保证。
- **macOS 签名/公证（方案见 [发布信任方案](portable-release-trust-v0.5.md)）：** 当前运行时 ad-hoc/未签名，`spctl` 拒绝；本机 0 个签名身份。tar.gz 不能被公证或 staple；推荐正式方案为 Developer ID 签名全部 Mach-O + 公证/装订 DMG + 真实浏览器 quarantine 首启验收，但需要 Apple Developer 凭证并批准将 macOS 正式发行格式从 tar.gz 改为 DMG。当前 macOS 正式发布 **BLOCKED**；未签名/未公证预览不得称为正式稳定包。
- **来源证明（详见 [发布信任方案](portable-release-trust-v0.5.md)）：** 之前 `gh attestation verify` 失败是受限缓存目录不可写；将 `XDG_CACHE_HOME` 指向可写临时目录后，四个上游 runtime 的 SLSA provenance 与 `gh release verify-asset` 均 **PASS（4/4）**；上游证明含 `self-hosted` runner 属性，不能把 `--deny-self-hosted-runners` 套给上游。PyPI Integrity API 查询 24 个 wheel 中 20 个有 provenance 可得、4 个 PyYAML cp314 wheel 为 404（未做密码学验证）。本项目最终资产的 attestation、immutable release（v0.4.0 当前 `immutable=false`）和最终 `SHA256SUMS` 尚未生成，仍 **BLOCKED**。

## 7. P0 状态总表与下一步

| 目标 | 输入锁定/静态审计 | 原生探针（探索性） | 按锁安装 | 原生 runner | 签名/证明 | P0 |
|---|---|---|---|---|---|---|
| `darwin-arm64` | **PASS** | **PASS**（Task 2 探索性；无 OS 级断网证明） | **PASS**（按锁安装到暂存运行时） | NOT_RUN | 上游 provenance **PASS**；当前产物 Gatekeeper **FAIL**（`spctl` rc 3）；发布签名/最终制品证明 **BLOCKED** | **BLOCKED** |
| `darwin-x64` | **PASS**（静态/跨平台解析） | **PASS**（§8.3：GitHub `macos-15-intel` 原生 x86_64；OS 级断网未施加） | **PASS**（GitHub runner 内按锁离线安装） | **PASS（仅 GitHub runner 标签）** | 上游 provenance **PASS**；未签名/无公证，最终制品证明 **BLOCKED** | **BLOCKED** |
| `linux-arm64` | **PASS**（静态/跨平台解析） | **PASS**（§8：原生 aarch64、glibc 2.36 容器，`--network none`） | **PASS**（容器内按锁离线安装） | NOT_RUN | 上游 provenance **PASS**；最终制品证明 **BLOCKED** | **BLOCKED** |
| `linux-x64` | **PASS**（静态/跨平台解析） | **PASS**（§8.3：GitHub `ubuntu-24.04` 原生 x86_64；OS 级断网未施加） | **PASS**（GitHub runner 内按锁离线安装） | **PASS（仅 GitHub runner 标签）** | 上游 provenance **PASS**；最终制品证明 **BLOCKED** | **BLOCKED** |

**Task 1 输入契约与锁已交付并通过复核/加固；四目标均已有一次性原生/容器探针通过记录（环境、隔离级别与限制见 §8），P0 仍须保持 BLOCKED。** 进入 P1 前还需：

1. 在最低 macOS 10.15/11.0 与 glibc 2.17 环境验证；当前 `macos-15-intel`、`ubuntu-24.04` 与容器 Debian 12 均高于最低版本。并补 x64 的 OS 级断网证据（当前仅 Linux ARM64 容器有 `--network none`）。
2. 完成最终允许清单构建与 `bin/rtc`；处理 `execution_jobs` 控制器模块边界与跨平台大小写归档审计；在四目标上验证实际 runner 与真实宿主。
3. 按 [发布信任方案](portable-release-trust-v0.5.md) 决定并落实 macOS 正式分发格式与 Developer ID 签名/公证/Gatekeeper 验收；取得 Apple 凭证前 macOS 正式发布保持 BLOCKED。决定 PyYAML provenance 缺口、启用/验证 immutable release，并在最终资产上生成/验证 attestation 与 `SHA256SUMS`。
4. 按 [许可方案](portable-licensing-v0.5.md) 在 P1 构建中实现许可生成器、补入固定上游 25 份文本并完成生成/对账；正式发布前由负责人/法律顾问复核。不要用 `metadata_ready` 代替真实 P0 门禁。

在这些完成前，不得将 P0 标为通过、进入 P1 或对外宣称 `v0.5.0` 可移植运行已证实。

## 8. P0 补证（2026-12-24 晚）：Linux ARM64 原生容器与方案评审

### 8.1 `linux-arm64` 原生容器实测（一次性暂存，不是最终发行包）

- 环境：macOS 26.4 ARM64 宿主上的 Colima aarch64 VM，Docker 29.5.2，Linux 内核 6.8.0-117-generic；固定镜像 `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`（arm64）。Debian 12、glibc **2.36**；容器内无系统 Python/pip/uv/curl/wget。
- 容器：`--platform linux/arm64 --network none --read-only --user 501:20`，仅 tmpfs `/work`、`/tmp`；不挂载真实 HOME、仓库或 Docker socket。这不是最低 glibc 2.17 环境或真实 GitHub runner 的验证。
- 输入：固定 runtime 归档 sha256 `5426f31a…1805c`、Skill 源副本、`linux-arm64.txt` 锁和六个 wheel；用包内 pip 以 `--no-index --only-binary=:all: --require-hashes --no-compile --find-links ... --target ... -r lock` 安装，**rc=0，stderr 0 B**。导入 `jsonschema`、`yaml`、`rpds` 成功，`yaml.__with_libyaml__ == True`；原生扩展为 AArch64 ELF，仅链接系统 glibc 基础库。
- OS 级断网：尝试连接 `1.1.1.1:443` 与 `192.0.2.1:9`，均为 `OSError: [Errno 101] Network is unreachable`。
- 探针：无效参数 exit 2 / `BAD_ARGUMENTS`；run `20261224-062352` 的 `init/status/report --locale zh-CN/validate` 全成功，`versions.rtc == versions.skill == "0.4.0"`、27 项 `validate` 检查通过、无错误；中文 HTML 1,659 B，SHA-256 `d6f5717b47c3a737899e67ae5c29896117eb9acf03b612637b3ab88637a0ed55`，再次 `report` 返回 `changed=false`。
- 整树迁移到含中文/空格路径后读取同一运行成功；`validate` 与产物摘要不变。程序树和外部 cwd 只读时新建 run `20261224-062353` 成功，程序树 5,774 条目前后完全一致、未新增缓存；只读输出 `init` 返回 exit 4 / `IO_ERROR`、无写入、未回退系统 Python。
- 状态：`linux-arm64` 容器原生探针 **PASS（仅此环境）**；最终发行包、`bin/rtc`、原生 GitHub runner、glibc 2.17、真实宿主均为 `NOT_RUN`。本机当时无可用原生 x64 环境（`arch -x86_64` 报 `Bad CPU type in executable`，容器 VM 为 aarch64），未使用 Rosetta/QEMU 模拟结果冒充原生；随后经授权用 GitHub 托管原生 x64 runner 补证，见 §8.3。

### 8.2 方案落盘与仍待决定

- 发布信任：上游 provenance/Release 关联已实测；macOS 推荐 Developer ID + 签名/公证/装订 DMG 路线，需用户批准格式变化并提供 Apple 凭证；最终制品 attestation、immutable release、PyYAML 4 wheel 无 provenance 的取舍仍待处理和验收。详见 [portable-release-trust-v0.5.md](portable-release-trust-v0.5.md)。
- 第三方许可：完成固定上游 25 份文本与归档/pip/wheel 许可盘点；推荐 54 文件镜像和构建时生成/对账方案，需负责人/法律顾问复核且在 P1 中实现。详见 [portable-licensing-v0.5.md](portable-licensing-v0.5.md)。
- **复审结论：仍是 BLOCKED。** §8.3 补证后四目标均已有原生/容器探针证据；主要剩余为：最低 macOS/glibc 环境与 x64 的 OS 级断网；最终允许清单包、`bin/rtc` 与真实宿主验收；Apple 签名/公证路线与凭证；最终 artifact/Release attestation 与 immutable release；完整第三方告知与法务复核。不得提前进入 P1。

### 8.3 原生 x64 GitHub runner 补证（2026-12-24）

用户授权临时推送 `feature/v0.5.0-portable` 与工作流后，GitHub Actions 运行 [51530442021](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51530442021) 于提交 `b9c77c322b6edf3d99f45235eab62e0f2a562ba9`；两个 GitHub 托管原生任务均成功：

| 目标 | GitHub runner | 实际主机 / 运行时 | 原生探针结果 | 证据摘要 |
|---|---|---|---|---|
| `darwin-x64` | `macos-15-intel` | `darwin/x86_64`；包内 CPython 3.14.11 x86_64；`yaml_with_libyaml=true` | 运行时/六 wheel 下载校验 → 按锁安装 rc=0/stderr 空 → `--invalid-portable-probe` rc=2 → `init/status/report zh-CN/validate`（27 项）→ 迁移后复用 → 只读程序树+cwd 新运行 → 只读输出 exit 4/`IO_ERROR`，均通过 | run `20261224-065219`，中文 HTML 1,659 B，SHA-256 `7c7bca73…85dc1e`；只读新 run `20261224-065233`，程序树 2,225 条不变；evidence JSON SHA-256 `d75179f1113bf684ddc2f03f4ebca85cb40afc6f16b46457e8f2b4c93cde3bad` |
| `linux-x64` | `ubuntu-24.04` | `linux/x86_64`；包内 CPython 3.14.11 x86_64；`yaml_with_libyaml=true` | 同类下载校验、按锁离线安装、无效参数、完整流程、迁移、只读与失败路径全部通过 | run `20261224-065206`，中文 HTML 1,659 B，SHA-256 `170e17cf…fc8947b`；只读新 run `20261224-065210`，程序树 5,142 条不变；evidence JSON SHA-256 `40db61acb9c360d765d0332c63f7a3895c65ca224643e719f219eb3a7cd53774` |

实现与工作流：[portable_p0_native_probe.py](../tools/portable_p0_native_probe.py)、[portable-p0-native-probe.yml](../.github/workflows/portable-p0-native-probe.yml)；该 workflow 仅 `contents: read`、不写标签/Release、不使用 secrets，输入全部从 `targets.json` 固定 URL/sha256 下载并校验。本案取证工具可重复使用；`b9c77c3` 的 GitHub 托管 runner 结果不是最终发行包的原生证明。

仍未被 x64 CI 覆盖：OS 强制网络隔离（工作流需联网下载固定输入，探针阶段未启用 `network none`/系统沙箱）、最低 macOS 10.15/11.0 或 glibc 2.17；真实宿主 Skill 发现也仍为 NOT_RUN。

## 9. 最终范围与 P1 Linux 便携构建验收（2026-12-24）

### 9.1 最终决定

- 正式支持仅 `linux-arm64` / `linux-x64`，glibc ≥ **2.28**，不支持 musl/Alpine、Windows；macOS v0.5.0 暂停正式发行（不提供预构建包，仅开发者源码说明，未来可另审恢复）。
- 发行包每个 Linux 架构一个 `rtc-0.5.0-rc.1-<target>.tar.gz`，唯一顶层 `report-to-crash-verify/`，内含内置 Python 3.14.11、完整标准库与 pip、锁定六包、`bin/rtc`、精简 SKILL、按需参考页、完整 54 文件许可镜像（254,567 B）与 `portable.json`。
- 先 `v0.5.0-rc.1` 候选再 `v0.5.0`；最终制品 attestation + immutable release + `SHA256SUMS`；DSH 真实宿主验收为稳定门槛，Claude Code/Codex 未测只作兼容目标。
- P0 四目标输入中 Darwin 条目/锁已移除（Task 1）；旧 darwin 探针证据只作历史记录，不代表当前支持。

### 9.2 本地构建与原生验收

本地 macOS 默认 APFS 对 Linux terminfo 的大小写冲突无法直接解包，故在原生 Linux ARM64 Docker 容器内运行纯标准库构建器（Python 3.11.2），源码挂载只读、固定 runtime/wheels 经校验后只写入容器临时文件系统：

| 目标 | 本地产物 | 结果 |
|---|---|---|
| `linux-arm64` | `rtc-0.5.0-rc.1-linux-arm64.tar.gz`，53,777,339 B，sha256 `25d1412b662f48941e4d373990911c3a54afa6bdf1f94c08b5e0d86d7a80ef94`（干净提交 `5187b8e`，source_clean=true） | 归档成员 4,944；许可 54/254,567 B；独立归档检查器通过；原生 ARM64 glibc 2.28 CLI 流程通过 |
| `linux-x64` | `rtc-0.5.0-rc.1-linux-x64.tar.gz`，68,980,497 B，sha256 `be6524145e416a9d4f551eca034650cc84311283b87fad0e6a02988ee1b71b90`（干净提交 `5187b8e`，source_clean=true） | 归档成员 4,944；许可 54/254,567 B；独立归档检查器通过；本机无原生 x64，未在原生环境运行 |

上述为本地干净提交工程验证；最终发布还要从合并后最终提交在 P5 GitHub 托管原生 runner 重建并由 P6 验收，不能将这些本地摘要当作 Release 摘要。

**ARM64 历史验证：** Debian 2.36 是早期临时包，Rocky 2.28 用 `5187b8e`。旧 Rocky 目录快照因缺少 `find` 无效，不能据此证明目录未变。`f854a01` 下载包已用新脚本重新验收，见[验收记录 §4](acceptance-v0.5.md)。

- 在 Debian 12 bookworm（glibc 2.36）容器内直接用最终 `bin/rtc`：无效参数 exit 2/`BAD_ARGUMENTS`；`init/status/report --locale zh-CN/validate` 通过（27 项）；中文 HTML 含 `证据裁决库 v0.5.0-rc.1`；整树迁移至中文/空格路径后同一运行摘要不变、`changed=false`；程序树/外部 cwd 只读时新建运行通过，程序树 5,232 条目不变；只读输出目录 exit 4/`IO_ERROR`、无写入、未回退系统 Python。
- 干净候选包复制到 **Rocky Linux 8.10** 原生 ARM64 容器（`--network none`、`--read-only`、无系统 Python/pip/uv、glibc **2.28**），通过同一组 `bin/rtc` 流程：无效参数、核心/中文报告、迁移复用、只读程序树+cwd、只读输出失败；中文 HTML SHA-256 `267b018baf48fdfb7441bc1cabb2119298cde633abe86716b641fd04a933ad39`。这实测了 glibc 2.28 产品支持底线与 OS 级断网（仅 ARM64 本次；x64 待 P5/P6 原生 runner）。
- 许可生成器真实输出 54 files / 254,567 B / 52 unique hashes；固定上游 25 文本入仓且逐字哈希验证，无格式化改写（其中两份原文本末尾空行由 git whitespace 检查排除，不改内容）。
- 干净提交 `5187b8e` 的本地全量回归：**Ran 1567 tests in 330.706s，OK（skipped=1）**（跳过为 macOS 文件系统 NFC/NFD 归一化测试）；含 P0/P1/P2/P3 新增测试。

### 9.3 尚未完成（不得跳过）

1. P5 在正式发布提交上重跑双架构构建、独立归档检查、attestation 与 `SHA256SUMS`；`f854a01` 仅为分支验证。
2. P6 干净提交的最终两架构归档；`linux-x64` 原生实包验收（含 glibc 2.28 环境）与 ARM64 最终包复验；DSH 隔离 profile 真实宿主发现/使用/卸载验收。
3. 启用/确认 immutable releases 并验证最终 `gh release verify`/`verify-asset`；用户 Gate 2/Gate 3 独立授权。
4. 最终第三方告知由负责人/法律顾问复核（当前 `third_party_notices_complete=false`）；这是发布前责任事项，不由生成器通过替代。
5. 任何上述失败/未测保持未通过，不能用本地临时构建或既有 P0 探针替代。
