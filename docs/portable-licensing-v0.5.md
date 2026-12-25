# v0.5.0 便携包第三方许可告知（已采纳完整镜像方案）

2026-12-24 · 基线 `v0.4.0`（`3950a82`）· 状态：**Q5=A 完整 54 文件许可镜像方案已采纳并已实现生成器；非法律意见；工程复核 PENDING、法律复核 NOT_OBTAINED，`third_party_notices_complete` 保持 false。**

## 1. 方案与实现状态

- 保持项目自身 `LICENSE`（Apache-2.0）与 `NOTICE` 不变；第三方告知不混入项目 `NOTICE`。
- 每个便携包顶层包含 `THIRD_PARTY_NOTICES`、`licenses/INDEX.json`、完整许可文本镜像；运行时原位许可不删除。`pip/_vendor` 原位副本与 dist-info canonical 文本比对相同后映射，不重复镜像第三次。
- 完整镜像 **54 文件 / 254,567 B**：上游固定提交根目录 25 份 `LICENSE*`（158,924 B） + 1 份 CPython stdlib `LICENSE.txt` + 22 份 pip/vendor 许可及 `AUTHORS.txt` + 6 份锁定 Python 包许可。唯一内容 52 个（含 AUTHORS），去重 252,438 B。
- 固定上游许可文本已作为纯文本资料入仓：[`packaging/third-party/python-build-standalone/20261215/`](../packaging/third-party/python-build-standalone/20261215/manifest.json)（25 份文本与逐文件 size/sha256；仅许可文本，不含源码/二进制）。逐字文本含原始换行，不对上游文本做格式化改写。
- 生成器 [`tools/portable_licenses.py`](../tools/portable_licenses.py) 已实现并集成到 [`tools/build_portable.py`](../tools/build_portable.py)：校验 runtime 归档摘要/成员、六 wheel 摘要/内容、上游 manifest 与 25 文本、原位/镜像一致性和精确计数；未知/缺失/不一致 fail closed。`tests/test_portable_licenses.py`、`tests/test_portable_build.py` 覆盖红绿与真实 54 文件构建。
- **限制：** 生成器实证的是“清单/文本一致且随包附带”，不构成法律意见或合规认证；`targets.json` 的 `third_party_notices_complete` 仍为 false。工程复核与法律复核分开记录，见[双层复核记录](license-review-record-v0.5.md)。

## 2. 已核对的输入事实

| 来源 | 数量/体量 | 处理 |
|---|---|---|
| 上游 `astral-sh/python-build-standalone` release `20261215` commit `e71e642…` | 25 份根 `LICENSE*`，158,924 B；`LICENSE` 为 MPL-2.0，其余含 CPython、BDB、OpenSSL3、zlib 等组件文本 | 逐文件核对 Git blob SHA-1 与本地 sha256；镜像至 `licenses/python-build-standalone/` |
| 每个 `install_only` runtime 归档 | 43 个许可/署名类文件（42 许可文本 + `AUTHORS.txt`）：1 stdlib、21 pip 许可、1 AUTHORS、20 pip-vendor 原位副本 | 从锁定 runtime 归档校验后读取；保留原位；不把上游根文本误认为已在归档中 |
| 六个锁定包、24 个 wheel | `attrs 26.1.0`、`jsonschema 4.26.0`、`jsonschema-specifications 2025.9.1`、`PyYAML 6.0.5`、`referencing 0.37.0`、`rpds-py 2026.9.1`；每 wheel 1 个许可文本，合计每目标 6 / 6,438 B | 从 wheel dist-info 读取并镜像到 `licenses/runtime/python-packages/<dist-info>/...` |
| `darwin-arm64` 探索性锁安装暂存（历史） | 含署名 49 个（48 许可 + AUTHORS） | 历史 P0 证据；Linux 包用生成器生成并验证，正式 Linux 安装见构建验收 |

归档不含上游 25 份根许可；上游 `python-licenses.rst` 只包含其中 4 份，不能替代。CPython stdlib `LICENSE.txt`（13,804 B）与上游 `LICENSE.cpython.txt`（36,164 B）内容不同，两者都保留。

## 3. 镜像布局与索引

```text
report-to-crash-verify/
├── LICENSE  NOTICE  THIRD_PARTY_NOTICES
├── licenses/
│   ├── INDEX.json
│   ├── python-build-standalone/   # 25 个授权组件文本
│   └── runtime/
│       ├── cpython/LICENSE.txt
│       ├── pip/                   # dist-info canonical 21 许可 + AUTHORS
│       └── python-packages/       # 六个包的 COPYING/LICENSE
└── runtime/python/...             # 原位许可文件保留
```

`INDEX.json` 记录 `schema_version`、product、target、Python 版本、上游 commit、54 条 entries（category/component/mirror_path/sha256/size/source/source_path）、20 条 `in_place_duplicates`（source_path/mapped_to/sha256/size）、totals/limitations/notice_file；排序稳定、无时间戳。`THIRD_PARTY_NOTICES` 由同一索引确定性渲染，并包含“非法律意见/复核事项”说明。实际 Linux 本地构建验证 54 entries / 254,567 B，归档顶层单一、无未索引许可文件。

## 4. 发布前复核事项

- **Berkeley DB：** 两个 Linux 归档均含 Berkeley DB 6.0.19 代码，见 §5。不能以没有 `libdb` 动态依赖为理由排除；完整源码获取说明仍待确认。
- **MPL-2.0 根许可：** 当前保守纳入全部 25 份；其确切适用对象和是否需要源码对应义务需法务复核，未确认前不删减。
- **CPython 两份文本：** 内容不同，各自保留；不得互相替代。
- **未来变化：** 更改 Python/包/pip/裁剪或升级 runtime 必须重新生成并评审；移除 pip 时删除相应镜像/索引条目并更新计数，不能保留声明漂移。
- **授权边界：** 本方案不是法律意见；用户 Q4/Q5 决定只表示接受该工程方案并承担后续复核安排，不表示已完成法务审查或保证合规。工程复核与法律复核不得互相替代，两条轨道均有记录并闭合后才可决定是否将 `third_party_notices_complete` 改为 true。

仓库外详细盘点（`rtc-p0-license/`，未提交）含 `license-inventory.json`、来源许可清单与草稿；本文件与已入仓固定文本、生成器/测试为当前权威实现依据。

## 5. 负责人复核清单（2026-12-25，未签核）

适用对象：[验收记录 §5](acceptance-v0.5.md) 的 `6659158` 两份分支归档。下列工程结果不自动适用于重新构建的制品，不是法律意见。

**已核对的工程证据**

- [x] 各包 `licenses/INDEX.json` 均列出 25 + 1 + 22 + 6 项，254,567 B，52 种内容，20 个原位映射。索引 SHA-256 分别为 ARM64 `d4fdd1c2992c577d178f1b863e038dd0a50a5fd4582bd1ce88744f130caac73b`、x64 `467c0551d115324baffd568443b4a068f0bc094e5822a476e0263d87cb1b74cb`。
- [x] 各包检查 71 个 ELF 普通文件，`readelf -d` 未见 `libdb` 的 `NEEDED` 项。但两个 `runtime/python/lib/python3.14/lib-dynload/_dbm.*.so` 都包含 `Berkeley DB 6.0.19: (May 31, 2013)`，`readelf -Ws` 显示 `db_create`、`db_version`、`__db_ndbm_open` 是模块内已定义的本地函数。ARM64 包内 `_dbm.library` 返回 `Berkeley DB`。这是静态包含的证据，不是单凭库名推断。
- [x] 两个 `_dbm` 文件的 SHA-256：ARM64 `144c37a94728ebc9f47611d699c44e6cccd896ccec89be89055fe81f4028df77`；x64 `a1bfb97f803ce5dd7af2e63d8baa1b8ef1e126e48f94539cfb82d7757c024d58`。

**发布前由负责人逐项记录证据；任一项未决均不签核**

- [ ] 对照 [Berkeley DB 文本第 1–3 条](../packaging/third-party/python-build-standalone/20261215/licenses/LICENSE.bdb.txt#L13-L27)，核对固定上游提交的实际源码版本、补丁、构建配置及适用许可。条款涉及 DB 与使用它的随附软件，不宜仅列一个数据库官网链接。
- [ ] 列明 `_dbm` 所含模块及需覆盖的随附软件范围；为每项准备对应完整源码或可再分发的固定获取地址、摘要、取用步骤与费用条件。核实来源可长期访问且内容对应两个架构，记录独立下载与比对结果。当前许可镜像本身不是源码获取说明。
- [ ] 将核实后的源码取得说明随包交付，并在发行说明中指明位置。用无仓库权限的环境按说明复验，确认保留了版权、条件及免责声明；不能满足时暂停分发并重新评审运行时方案，不静默裁剪标准库。
- [ ] 确认上游 MPL-2.0 覆盖哪些文件、是否有修改或对应源码提供义务，记录理由与告知路径。保留两份不同 CPython 文本，核对 pip/vendor、六包及项目自身 LICENSE/NOTICE 的归属和署名。
- [ ] 正式构建后重跑双包结构、镜像、原位许可、源码链接和摘要核对；确认 PyYAML 来源缺口已披露。留存 **负责人、日期、发布提交、双包 SHA-256、证据链接、结论与例外** 后再决定是否更新 `third_party_notices_complete`。更换版本、运行时或依赖后重新审查。

## 6. 源码与许可追溯（2026-12-25，工程核查，不代替签核）

**已集成：保留完整运行时，在新构建的 `THIRD_PARTY_NOTICES` 第 5 节内附来源、取用步骤和摘要。** [英文取得说明](portable-source-access-v0.5.md) 中的五份源码已匿名下载，合计 63,282,830 B。它们是供两架构共用的上游材料，不放入 Skill 扫描目录。54 份许可镜像及索引不变，未新增发行资产，`third_party_notices_complete=false`。

复验：从初版草稿重新提取五个 URL 并匿名下载，五项 SHA-256 再次通过；当时的 `6659158` 分支源码树匿名访问 HTTP 200，不代表未推送的提交可公开访问。将首次下载的文件只读挂载至断网 Linux，按草稿执行 `sha256sum --check --strict`，五项均为 `OK`。未验证长期备用地址或最终发行版。

### Berkeley DB 与 CPython

- [固定提交的下载清单](https://github.com/astral-sh/python-build-standalone/blob/e71e6429170678ded6b7c5033cb9a71254df6260/pythonbuild/downloads.json) 将 `bdb` 指定为 Sleepycat 许可的 6.0.19。DB 和 CPython 下载体积、摘要均匹配该清单。[上游变更说明](https://github.com/astral-sh/python-build-standalone/releases/tag/20251031) 与 §5 实物吻合。不要用其他 6.x 版本或不同许可的源码代替。
- DB 源码原件 `LICENSE` 为 7,310 B，SHA-256 `b78815181a53241f9347c6b47d1031fd669946f863e1edc807a291354cec024b`。两包镜像 7,293 B；逐字比较仅源码原件多开头 17 B `/*-\n * $Id$\n */\n\n`。保留原件及上游镜像各自的原始字节，不改写镜像。CPython 源码顶层 `LICENSE` 与两包标准库镜像 13,804 B 完全一致，不取代提供方另附的 36,164 B 文本。
- [DB 构建脚本](https://github.com/astral-sh/python-build-standalone/blob/e71e6429170678ded6b7c5033cb9a71254df6260/cpython-unix/build-bdb.sh) 解包后使用 `--enable-dbm --disable-shared`、`ac_cv_func_pthread_yield=no` 和 `-fPIC`，该脚本无显式打补丁步骤。[CPython 构建脚本](https://github.com/astral-sh/python-build-standalone/blob/e71e6429170678ded6b7c5033cb9a71254df6260/cpython-unix/build-cpython.sh#L661-L666) 选择 `bdb`；[扩展配置](https://github.com/astral-sh/python-build-standalone/blob/e71e6429170678ded6b7c5033cb9a71254df6260/cpython-unix/extension-modules.yml#L204-L227) 用 `USE_BERKDB`、链接 `db`、构建共享 `_dbm`。提供方归档中 74 份 `.patch` 未命中 `_dbmmodule.c` 字面路径；这不证明 CPython 未修改或所有补丁都应用了，须保留整套构建源和条件规则。
- [许可第 3 条](../packaging/third-party/python-build-standalone/20261215/licenses/LICENSE.bdb.txt#L18-L27) 涉及 DB、使用它的随附软件及可执行文件所含模块。先纳入 DB、CPython、提供方补丁与配置、对应 RTC 源码；签核前按两架构实际链接输入和调用关系确认是否还需其他源码。不能以 RTC 未直接调用 DB、或只提供 `_dbmmodule.c` 为充分依据。

### MPL-2.0 要按文件区分

1. **构建工具。** [上游维护者说明](https://github.com/astral-sh/python-build-standalone/issues/534#issuecomment-2671808133) 强调许可针对提供方项目本身。不能仅因使用该构建工具而推定整个 RTC 适用 MPL，也不能把早期问答当成当前归档所有文件的豁免。若镜像构建源码，应保留 MPL 文本、文件头和其他组件告知；逐文件复核可能进入产物的补丁内容。
2. **证书数据。** 两份 `install_only` 中发现独立的 certifi MPL 告知。pip 26.3.1 安装副本、`ensurepip` 内置 wheel、[pip 源码](https://pypi.org/project/pip/26.3.1/) 和 [certifi 源码](https://pypi.org/project/certifi/2026.10.23/) 的 `cacert.pem` 均为 235,863 B，SHA-256 `2ef52ad56b4803e264045c915e55c236cbfa045b84b81efefc218a19eb44bd2b`，对应 989 B 许可一致。另已核对 [certifi 标签 2026.10.23](https://github.com/certifi/python-certifi/tree/b60466c9f2882d9cf088943c650b0faac06c080c)（提交 `b60466c9f2882d9cf088943c650b0faac06c080c`，树 `57dea1bac39c956953b2ce1991cb3d9f90feebfb`）：该标签证书与包内相同，提交 `b60466c9…` 修改 `certifi/__init__.py` 和 `certifi/cacert.pem`，`5cb238c…` 删除 emSign 根等修改有仓库历史；Makefile 用 `https://mkcert.org/generate/` 加 `strip-non-ascii` 生成证书，因此在 sdist 之外保留含 `Makefile`/`strip-non-ascii`/`.github` 的源码快照。`mkcert.org` 活地址不是不可变版本；SPDX 列表出现 MPL 名称本身不证明适用。保留原始告知和 PEM，确认这些修改的首选形式与告知方式是否足够，滚动链接不能充当不可变版本。
3. **复核标准。** 对照 [MPL §§3.1–3.4](../packaging/third-party/python-build-standalone/20261215/licenses/LICENSE#L160-L204)：区分源形式、可执行形式和较大作品，保留告知和接收人权利；对适用的可执行形式，在合理时间内告知取得相应源码的方式，费用不超过向接收者分发的成本。当前方案拟免费提供。标记搜索不是穷尽性权属审计。

### 交付和失败处理

1. 发布负责人先确认上述范围、许可、长期可用性及公开联系人。核对包内 RTC 链接与最终 `source_commit`，不可沿用分支 SHA。对需要分发的原始源码保留不可变副本及许可。首选已有、无需登录的公开地址，加上由项目控制的免费备用下载；GitHub 自动生成的压缩字节可能改变，须保留已核验副本。私有本地缓存不等于用户可取得。
2. 构建器根据版本、架构、提交和 `source_clean` 生成标题及源码链接，非干净构建说明本地修改未包含。检查器不依赖本地文档，分别校验标题和固定正文 SHA-256；清单内摘要即使同步重算也不能替代固定值。修改英文正文（含换行）须重新核验来源并更新生成器和检查器两个固定摘要。旧 `6659158` 包未含第 5 节，应用原提交检查器回顾历史证据；不得将其当作新候选包。若新增 Release 源码资产，须先调整资产白名单、摘要及证明流程并获单独授权。
3. 带着两个最终包，在无仓库权限的环境逐个试取、运行包内校验块，核对许可差异、证书副本、模块来源与备用通道。缺失、漂移、无法免费提供或适用范围未定时停止分发。最终复核前保持 `third_party_notices_complete=false`。本轮未上传源码、未启用托管、未承诺长期服务。

## 7. 源码备用包与负责人记录准备（2026-12-25）

[`tools/source_kit.py`](../tools/source_kit.py) 可从已核验的六个上游归档构造确定性 `rtc-<version>-source-kit.tar.gz`，独立检查外层摘要、固定清单及源码字节；加入 certifi 官方 GitHub 标签归档后六项合计 63,419,065 B。方案、调用方法与发布渠道约束见[源码备用包方案](portable-source-kit-v0.5.md)。发布工作流现按五资产契约集成源码包及独立 sidecar，并对其生成/验证来源证明；未执行正式发布或启用托管。

可填写的记录见[工程/法律双层复核模板](license-review-record-v0.5.md)。当前工程复核 `PENDING`、法律复核 `NOT_OBTAINED`；工程负责人只能完成工程复核，法律复核须由合资格顾问或组织授权法务另行记录。两层的人员、日期、范围、最终提交/制品摘要和决定均未填写前，`third_party_notices_complete=false`。
