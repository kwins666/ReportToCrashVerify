# 第三方源码备用包方案

2026-12-25 · 适用 Python 运行时 pin `20261215` 的 Linux 便携包 · **工程工具与五资产发布流程已实现并通过分支验证；正式 Release 尚未创建。个人学习项目，不作正式法律签核。**

本方案补充[源码取得说明](portable-source-access-v0.5.md)，不改变便携包内容、安装步骤或 54 份许可镜像。源码备用包用于上游地址失效时取得第三方对应源码，不是安装包，也不构成法律意见。

## 1. 打包内容

[`tools/source_kit.py`](../tools/source_kit.py) 只从本地输入目录校验固定字节后打包，默认不联网、不上传、不安装。产物为确定性 `rtc-<version>-source-kit.tar.gz` 与独立 `.sha256`：

```text
rtc-source-kit/
├── README.txt             # 范围、复核状态、逐项来源与固定摘要
├── SOURCES.json           # 机器可读清单，review_status=pending
├── SHA256SUMS             # 包内文件摘要；须在验证外层来源后使用
└── sources/               # 六个未改写的上游源码归档
```

| 源码文件 | 字节 | SHA-256 |
|---|---:|---|
| `db-6.0.19.tar.gz` | 36,541,923 | `2917c28f60903908c2ca4587ded1363b812c4e830a5326aaa77c9879d13ae18e` |
| `Python-3.14.11.tar.xz` | 24,249,692 | `700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335` |
| `pbs.tar.gz` | 420,406 | `aac4c770bdc0cb225ef78ad2766f6b56e0a727288c90be93c483dd646bce6fd3` |
| `pip-26.3.1.tar.gz` | 1,934,584 | `ee241985dd691cdaad474d27452e5014a546fb24b174c8b6419f8b77792c6a79` |
| `certifi-2026.10.23.tar.gz` | 136,225 | `a9895e6e2758b371e0545e321a3a8fd1fcfd9829ada8824a936dfb16aaaf36cd` |
| `certifi-2026.10.23-source.tar.gz` | 136,235 | `2780dc8e8ee06a835e0f0285d9e234edc56dbabdfbc0ec2195b9ee93dc0f8ff8` |

六项合计 63,419,065 B。最后一项补足 certifi 的首选修改形式证据：原 PyPI sdist 已包含 `LICENSE` 与 `certifi/cacert.pem`；[GitHub 标签源码归档](https://github.com/certifi/python-certifi/archive/refs/tags/2026.10.23.tar.gz)额外保留 `Makefile`、`strip-non-ascii`、`.github/`、`.gitignore`、`SECURITY.md`。该快照对应 `certifi/python-certifi` 标签 `2026.10.23` 的提交 `b60466c9f2882d9cf088943c650b0faac06c080c`（树 `57dea1bac39c956953b2ce1991cb3d9f90feebfb`）；已将解包后的 21 个文件逐字节与固定提交克隆对照，未包含 `.git` 历史。

两份 certifi 归档各保留原件；不覆盖或改写原文件。`cacert.pem` 与运行包内置及 pip 源码副本一致，235,863 B，SHA-256 `2ef52ad56b4803e264045c915e55c236cbfa045b84b81efefc218a19eb44bd2b`。

项目自身的 Skill/启动器/构建脚本不在 `sources/` 中；`SOURCES.json` 记录本次 `source_commit` 和仓库树地址，发布时由同一仓库标签的源码归档提供。第三方材料及项目源共同覆盖 Berkeley DB 第 3 条和 MPL 告知复核范围；最终范围仍由负责人确认。

## 2. 构建与独立检查

维护者在含上述六个原件且已独立校验的目录运行。`--source-commit` 使用将据以交付的项目提交，不得写占位符或分支名：

```sh
python3 -B tools/source_kit.py build \
  --inputs-dir /absolute/path/to/verified-sources \
  --out-dir /absolute/path/to/new-output \
  --version 0.5.0-rc.1 --source-commit <40-lowercase-hex-commit>
```

工具拒绝缺失、非普通文件、大小/摘要不匹配、非法版本/提交、已有输出和临时残留。生成过程在内存中读取六个文件，归档元数据固定，同一输入与环境输出字节一致。工具返回包摘要与字节数；不打印或上传源码。

检查已下载的包时，先在可信 Release 记录中确认外层 `.sha256` 与来源证明，再从同上提交的可信源码树运行：

```sh
python3 -B tools/source_kit.py check /absolute/path/to/rtc-0.5.0-rc.1-source-kit.tar.gz \
  --version 0.5.0-rc.1 --source-commit <40-lowercase-hex-commit> --sha256 <expected-kit-sha256>
```

检查器流式读取，不落盘解包；校验外层摘要、单一顶层、固定成员与模式、规范元数据（含所有者名）、清单/README/摘要文本、六个源码大小与摘要，并排空 gzip 流以检查 CRC、截断和尾部多余字节。任何重算清单或摘要的篡改也不能替代固定值。通过后，解压目录内仍可运行 `sha256sum -c SHA256SUMS`；若使用者不使用 Python，可仅依赖外层摘要/来源证明和标准哈希工具。

该工具及测试 [`tests/test_source_kit.py`](../tests/test_source_kit.py) 只提供工程完整性与可复验性，不把 `review_status` 改成已签核。

## 3. 备用下载渠道与发布门禁

**采用：** 将源码包与独立 `.sha256` 作为最终不可变 GitHub Release 的附加资产，由 `release-build.yml` 从固定上游输入与最终提交重新生成，并纳入同一 SLSA 证明和 Release 验证。GitHub 公共仓库的 Release 存储无需额外付费；正式发布时须由项目负责人确认账户/仓库长期管理及免费获取承诺。

**发布契约已调整：** 最终 Release 为五个资产：两架构归档、只含两架构归档的 `SHA256SUMS`、源码包及源码包独立 `.sha256`。`release-build.yml` 新增 `source-kit` 任务，使用 `fetch_portable_inputs.py --sources-dest` 获取并校验固定源码输入，构建、检查后上传；`finalize` 等待其成功，汇总全部资产后再生成 `SHA256SUMS`、证明并验证五个文件。源码包及其 sidecar 不列入 `SHA256SUMS`，避免强制安装用户下载约 60 MB 源码；安装步骤保持不变。升级预检要求 Release 包含对应架构归档、`SHA256SUMS`、源码包及 sidecar，其中源码包仅核对资产元数据与 sidecar 大小，不下载源码。

**边界：** 代码仓库与 Actions artifact 都不是分发渠道。仅保存在本地或 30 天 Actions artifact 不足以构成长期备用下载；必须完成受授权的正式 Release（及不可变设置和证明验证）。本轮未创建标签、Release 或上传发布资产。

任何备用渠道均不改变工程告知边界。个人学习项目不设正式法律复核门槛；渠道仍应满足：无需登录或付费、固定文件名与 SHA-256、与最终发布提交及制品一同记录、保留未改写的原始源码与许可、能测试缺失/篡改时失败关闭。材料留档见[轻量记录](license-review-record-v0.5.md)；若将来正式或商业分发，再按需评估法律事项。

## 4. 本地实包验证（2026-12-25，尚未发布）

以提交 `99e46c9bbbdd592ecf1b888d4bc225ba420fb760` 从已核验输入重建，五文件大小与摘要均匹配[来源证明 86665855](https://github.com/kwins666/ReportToCrashVerify/attestations/86665855)的五个 subject，并逐项通过 `gh attestation verify`：

- 归档：`rtc-0.5.0-rc.1-source-kit.tar.gz`，63,240,124 B，SHA-256 `452da1fa2252e715852925834e4d2f8b3dc6b7aa6277fe3809f9acdb2772972e`；sidecar 为 `<digest>  <filename>\n`，99 B，SHA-256 `31552af3f4e1bc0221a56e929bbd7f109c2494ebb2d37d95bdda5a89961bbd48`。它们是分支候选制品，不是已发布 Release 资产。
- 在同一环境独立构建第二次，归档字节与 sidecar 均与第一次逐字节相同。此前 `b75ef0d` 的构建及源码包任务成功，但汇总步骤缺少 `RTC_VERSION` 环境导致最终证明核验失败；修复提交 `99e46c9` 补齐环境并加测试，失败运行资产未沿用。
- 在无网络、只读根、非 root、无宿主挂载的 Linux ARM64 容器中，只读挂载源码树和产物：`sha256sum -c` 校验外层 sidecar 通过；`source_kit.py check` 返回成功（6 项源码、63,419,065 源码字节、`review_status=pending`）；解压后 `sha256sum -c SHA256SUMS` 的 8 个文件全部通过；两架构归档的 `SHA256SUMS` 也通过。
- 在容器临时目录复制归档并翻转末尾一字节，保留原期望摘要运行检查，返回 `success=false`、`SHA256_MISMATCH`；截断最后 8 字节且不提供期望摘要时返回 `success=false`、`ARCHIVE_INVALID`。测试套件还覆盖重算清单/摘要、替换源码、额外/越界成员、符号链接、缺文件、非规范所有者名、错误提交/版本及一次性输入迭代器等拒绝路径。
- 五文件均已由 `gh attestation verify` 核验；实际 Release、不可变设置及外部长期下载仍不存在。本轮 Actions bundle 因网络过慢未作为下载证据，使用本地重建字节核验同一提交证明，细节见[验收 §8.4](acceptance-v0.5.md#84-五资产发布契约验收2026-12-25最新候选-99e46c9)。
