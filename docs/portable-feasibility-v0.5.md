# v0.5.0 P0 可行性记录：四平台运行时、依赖锁与隔离探针

2026-12-24 · 基线 `v0.4.0`（`3950a82`）· 范围：实施计划 Task 1 与 Task 2 的 P0 试验，不改产品代码。

**P0 总判定：`BLOCKED`，尚未通过。** 四个目标的运行时与依赖输入锁定已实测；纯数据契约校验经过独立复核和加固。原生探针目前只在 **`darwin-arm64`** 上以一次性暂存树完成（探测通过），其余三个目标未原生执行；按正式锁安装的 macOS ARM64 探索性暂存树也通过核心流程，但不是最终发行包。签名/公证、来源证明、完整第三方告知、四目标原生运行和真实宿主验收仍不满足。**不得据此进入 P1、称 P0 已完成或准备正式发布。**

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

每份锁是 pip requirements 文本：`# target: <id>` 加六行精确 `name==version --hash=sha256:...`，没有未哈希/未固定行，不含 pip。已对四目标分别做隔离 `pip install --dry-run --ignore-installed --no-index --require-hashes --find-links <wheel-dir> --platform <tag> --python-version 3.14 --implementation cp --abi cp314 --target <temp> -r <lock>`，均只解析出上述六包；将 `linux-x64` 锁中 `attrs` 哈希改一位后 pip 退出 1 并报 `THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENT FILE`。这只证明锁定/解析和哈希约束，不代表三目标原生运行时已安装或加载。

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
- **系统级断网未验证（BLOCKED）：** `/usr/bin/sandbox-exec` 返回 `sandbox_apply: Operation not permitted`（rc 71）；空 PATH/无外网依赖的本地运行不能替代网络隔离证明。未做网络系统调用级审计。
- 只有 `darwin-arm64` 执行；`darwin-x64`、`linux-arm64`、`linux-x64` 原生探针均为 **NOT_RUN**。未生成允许清单发行包、`bin/rtc`、校验和或 Release 资产，未做真实宿主 Skill 发现或完整业务流程。
- 本轮最终本地全量回归：**1484 项，1483 通过、1 跳过（macOS 文件系统 NFC/NFD 归一化）、0 失败**（1439 项基线 + 新增 45 项：37 项输入契约 + 8 项探针）。全量回归覆盖代码，但不替代上面逐目标原生/宿主验收。

## 6. 许可、签名与证明缺口

- **第三方告知未完成：** 原始归档按 basename 匹配有 43 个许可/署名类文件（含 4 个 `LICENSE.APACHE`/`LICENSE.BSD` 变体与 1 个 `AUTHORS.txt`，纯 `LICENSE`/`LICENSE.txt`/`LICENSE.md`/`COPYING` 为 38 个）；最终暂存运行时按排除 AUTHORS 的口径有 48 个许可类文件（1 个 CPython 标准库 + 47 个 site-packages；确切 basename 标准集为 44 个，另有 4 个变体）。早期“44 个”口径已纠正为不同统计集合，不能作为完整许可清单。`third_party_notices_complete` 四目标均为 `false`；需要从固定上游提交与 wheel 组装发行告知，移除 pip 时还要重新核对。
- **macOS 签名/公证：** 当前运行时 ad-hoc/未签名，`spctl` 拒绝；项目需决定使用何种 Developer ID/公证策略或明确用户操作流程，并实测 quarantine 首启。不得宣称已签名/公证或已通过 Gatekeeper。
- **来源证明：** GitHub API 对四个 runtime digest 各列 2 条 attestation；`gh attestation verify ...` 因 `no valid Sigstore verifiers could be initialized` 未能完成密码学验证。wheel 仅核对 PyPI JSON 的哈希/大小/许可元数据，未另行验证发布者证明。最终构建必须重新获取并验证。

## 7. P0 状态总表与下一步

| 目标 | 输入锁定/静态审计 | 原生探针（探索性） | 按锁安装 | 原生 runner | 签名/证明 | P0 |
|---|---|---|---|---|---|---|
| `darwin-arm64` | **PASS** | **PASS**（暂存副本，在线临时依赖 + 按锁安装各一轮） | **PASS**（仅按锁安装到暂存运行时） | NOT_RUN | 当前产物 Gatekeeper **FAIL**（`spctl` rc 3）；发布签名/证明 **BLOCKED** | **BLOCKED** |
| `darwin-x64` | **PASS**（静态/跨平台解析） | **NOT_RUN** | **NOT_RUN** | NOT_RUN | **BLOCKED**（未签名/无公证） | **BLOCKED** |
| `linux-arm64` | **PASS**（静态/跨平台解析） | **NOT_RUN** | **NOT_RUN** | NOT_RUN | **BLOCKED**（证明未验证） | **BLOCKED** |
| `linux-x64` | **PASS**（静态/跨平台解析） | **NOT_RUN** | **NOT_RUN** | NOT_RUN | **BLOCKED**（证明未验证） | **BLOCKED** |

**Task 1 输入契约与锁已交付并通过复核/加固；Task 2 仅 `darwin-arm64` 探索性通过，P0 必须保持 BLOCKED。** 进入 P1 前还需：

1. 在全部四个原生目标上（或经批准的可信原生环境）用最终暂存构建、按锁安装并执行探针/核心流程；记录真实 OS/架构、最低版本、失败与未测项。
2. 完成最终允许清单构建与 `bin/rtc`；处理 `execution_jobs` 控制器模块边界与跨平台大小写归档审计；在四目标上验证实际 runner 与真实宿主。
3. 决定并落实 macOS 签名/公证与 Gatekeeper 用户流程；完成来源证明的密码学校验和第三方许可告知；不要用 `metadata_ready` 代替真实 P0 门禁。

在这些完成前，不得将 P0 标为通过、进入 P1 或对外宣称 `v0.5.0` 可移植运行已证实。
