# v0.5.0 便携发行包第三方许可告知方案

2026-12-24 · 基线 `v0.4.0`（`3950a82`）· 状态：**方案未采纳（Q4=B，2026-12-24）；暂不采用本文 54 文件镜像/生成方案，继续盘点并等待后续法务审查**。本方案仅保留为讨论草稿，非法律意见；未实现生成器/许可入仓/告知，`third_party_notices_complete` 保持 `false`。

本文只确定工程结构和生成规则；正式发布前由项目负责人及合格法律顾问复核，不对合规性或可再分发范围作保证。

## 1. 已核对材料

固定输入为 `astral-sh/python-build-standalone` 20261215（commit `e71e6429170678ded6b7c5033cb9a71254df6260`，tree `e0dea4068ab5bab4bb4c00a6976b36a59cfaac93`）的四个 `install_only` 归档、`requirements.txt` 锁定包与四份锁。

| 来源 | 实际清点 |
|---|---|
| 上游固定提交根目录 | **25 个 `LICENSE*` 文本，158,924 B**；根 `LICENSE` 为 MPL-2.0，另有 CPython、BDB、OpenSSL 3、zlib 等组件文本；逐文件核对 Git blob SHA-1 与本地 sha256 |
| 上游 `python-licenses.rst` | 105,875 B，只完整包含 25 份中的 4 份，**不能替代**独立许可文件 |
| 每个 `install_only` 归档 | **43 个许可/署名类文件**：42 个许可文本 + `AUTHORS.txt`；四平台路径/内容/哈希一致；含 CPython stdlib `LICENSE.txt`（13,804 B）和 pip 26.3.1 的许可、署名及 pip vendored 许可（dist-info 副本 20 + 原位副本 20） |
| 归档中的关键缺口 | 没有 `PYTHON.json`，也没有上游根目录的 25 个 `LICENSE*`；归档 stdlib `LICENSE.txt` 与上游 `LICENSE.cpython.txt` 内容不同，两者都需保留 |
| 六个锁定 Python 包 | `attrs 26.1.0`、`jsonschema 4.26.0`、`jsonschema-specifications 2025.9.1`、`PyYAML 6.0.5`、`referencing 0.37.0`、`rpds-py 2026.9.1`；每目标各 1 个许可文本，共 6 个/6,438 B，四平台内容相同，均为 MIT 文本 |
| `darwin-arm64` 按锁安装后的暂存运行时 | 实测许可/署名类文件 **49 个**（48 许可文本 + `AUTHORS.txt`）；精确 basename 44 个；其余三平台未原生安装，不把该计数当作已原生验证 |

## 2. 原建议的分层方案（未采纳，保留讨论）

保持项目自身 `LICENSE`（Apache-2.0）与 `NOTICE` 不变；不要将第三方文本混入项目 `NOTICE`。在发行包顶层新增：

```text
report-to-crash-verify/
├── LICENSE                       # 项目自身，保持
├── NOTICE                        # 项目自身，保持
├── THIRD_PARTY_NOTICES           # 构建时生成：固定来源、分层说明、索引与限制
├── licenses/
│   ├── INDEX.json                # 机器映射：mirror/source/sha256/size/component
│   ├── python-build-standalone/  # 25 个上游根 LICENSE* 完整文本
│   └── runtime/
│       ├── cpython/LICENSE.txt
│       ├── pip/                  # 21 个 pip/vendor canonical 许可 + AUTHORS.txt
│       └── python-packages/      # 六个锁定包各自许可（保留各自路径名）
├── runtime/python/...            # 归档与安装后的原位许可文件全部保留
└── ...                           # 其余便携 Skill 资源
```

- **保留原位许可：** `runtime/` 内归档自带和安装后的 `*.dist-info/licenses/` 文件继续保留；顶层 `licenses/` 作为稳定可发现的完整镜像。`pip/_vendor` 原位 20 个副本通过哈希映射到 canonical 镜像，不另复制第三份。
- **镜像规模（当前输入）：** 54 个文件 = 25 上游 + 1 CPython stdlib + 22 pip/vendor（含 `AUTHORS.txt`）+ 6 包许可；合计 **254,567 B**（53 个许可文本 + 1 个署名文本）；去重后 52 个唯一内容 / 252,438 B。重复的 2 份为 `tomli`/`tomli_w` 与 `jsonschema-specifications`/`referencing`，仍保留各自命名归属。
- **机器索引：** 每个镜像项记录 `mirror_path`、源类型/路径、组件与版本、大小、sha256；`INDEX.json` 同时记录原位重复映射。排序稳定、无时间戳或仅用受控 `SOURCE_DATE_EPOCH`，便于复现。

## 3. 生成与失败闸门

1. 固定输入全部校验：runtime 归档和 24 个 wheel 的 size/sha256 与 `packaging/platforms/targets.json`、锁一致；上游 25 个文本与固定 commit/tree 的 Git blob 和 sha256 一致。禁止使用 `latest` 或在线网页内容作为构建输入。
2. 对最终运行时树遍历文件，按许可/署名 basename 规则清点并与清单对比；未知或缺失许可文本、哈希/路径不符立即失败（fail closed），不静默生成不完整告知。
3. 从锁定归档/ wheel 提取文本，补入固定上游 25 份文本；生成 `licenses/` 和 `INDEX.json`，对每个镜像做逐字节/哈希核对。
4. 由同一清单渲染 `THIRD_PARTY_NOTICES`（含固定版本、来源提交、许可分组、完整文本位置、复核限制）；不要手写版本清单导致漂移。
5. 验证最终归档包含 `THIRD_PARTY_NOTICES`、`LICENSE`、`NOTICE`、`licenses/`，且无未声明文件；任何包/运行时升级、裁剪 pip、增加依赖都必须重新生成并人工审核。

上游 25 份许可文本不在运行时归档内，建议将其作为固定许可资料放入源码仓库 `packaging/third-party/python-build-standalone/20261215/`（约 159 KB，仅文本，不含源码/二进制）；或者在构建时从固定 commit 获取并校验 Git blob/sha256。本 P0 仅完成方案与仓库外盘点，尚未把文本或生成器加入仓库。

## 4. 发布前必须解决的法律/解释问题

- **Berkeley DB：** `LICENSE.bdb.txt` 含“提供获取完整源代码信息”的再分发条件；实际是否链接 Berkeley DB、如何提供源码获取信息需技术/法务确认。
- **MPL-2.0 根许可与组件许可范围：** 保守方案纳入全部 25 份文本；实际需要哪些、是否可为每平台裁剪，需复核上游组件清单。
- **CPython 两份文本：** 上游 `LICENSE.cpython.txt` 与归档 stdlib `LICENSE.txt` 内容不同，不能互相替换；当前建议都保留。
- **pip 裁剪：** 若后续移除 pip 以缩小体积，必须重算许可清单和镜像，不得留下声明漂移。
- **法律边界：** 上述是工程盘点，不是法律意见；最终告知是否充分、是否需要额外源码提供义务或署名要求，由项目负责人及合格法律顾问在正式发布前确认。`third_party_notices_complete` 只有生成器与实际发行包验证通过且负责人/法务复核后才可更新。

仓库外详细盘点与样例位于 `rtc-p0-license/`（`LICENSE_PLAN.md`、`license-inventory.json`、`THIRD_PARTY_NOTICES.draft.md`、拟议 54 文件镜像），未提交；本文件为可审计的方案摘要。
