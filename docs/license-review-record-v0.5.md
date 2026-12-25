# v0.5.0 第三方许可复核记录模板（未签核）

**状态：PENDING — 尚无人签核，`third_party_notices_complete=false`。**
2026-12-25 · `feature/v0.5.0-portable` / Draft PR #5

本文是供项目负责人及获授权的复核人填写的工程记录模板，不是法律意见，也不代替适用法律评估。未填写、未核对最终制品或只有工程测试通过，均不得把状态改为已签核。

## 1. 当前审查对象与证据

- 已通过双架构 CI 的候选提交：`bb6cb170a85c80148f540dfb845ed1592ebd1806`；[构建 51714411490](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51714411490)、[离线矩阵 51714411473](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51714411473)、[来源证明 86604068](https://github.com/kwins666/ReportToCrashVerify/attestations/86604068)。两包均为 `0.5.0-rc.1`，ARM64 53,781,069 B、SHA-256 `84e57315e1689fa54473d21d47011d33c9aa4e221c9fa8c1d4288d126bf53121`；x64 68,986,855 B、SHA-256 `db7df32c6833bac6651519664a671b8cef59645c8a496bf9f3ca732682dd5ca8`。
- 旧候选 `bb6cb17` 每包装有 54 份许可/署名镜像、`THIRD_PARTY_NOTICES` 五份可选源码取得说明，且已独立验证第 5 节的五项摘要。详细追溯见[许可记录](portable-licensing-v0.5.md)与[源码取得说明](portable-source-access-v0.5.md)。加入源码包发布资产后的新候选必须重新构建、验证并据此签核，不能沿用旧摘要。
- [`portable-source-kit-v0.5.md`](portable-source-kit-v0.5.md) 把 certifi GitHub 标签归档补入六项源码备份，并将源码包及 sidecar 接入五资产发布流程；源码包未发布，亦不等于已有可长期下载的正式 Release。
- 本地演示源码包（`60107b1`，六项）已完成确定性复建、断网 Linux 容器校验及篡改/截断拒绝，摘要见[源码包方案 §4](portable-source-kit-v0.5.md#4-本地实包验证2026-12-25尚未发布)。该包未上传，不是 Release 资产。
- 复核工具：[`portable_licenses.py`](../tools/portable_licenses.py)、[`check_portable_archive.py`](../tools/check_portable_archive.py)、[`source_kit.py`](../tools/source_kit.py) 及对应测试。`third_party_notices_complete=false` 是机器可读清单和检查器的安全默认值，未经人工复核不得改为 true。

## 2. 已核对的工程事实

| 项目 | 工程结论 | 证据 |
|---|---|---|
| Berkeley DB | 两架构 `_dbm` 模块均静态包含 Berkeley DB 6.0.19；未见 `libdb` 动态依赖 | 候选归档；[许可记录 §5–6](portable-licensing-v0.5.md) |
| DB 构建与补丁来源 | 固定提供方提交选择 `bdb`、链接 `db`、以 `--disable-shared` 构建；下载清单锁定 6.0.19 | PBS `build-bdb.sh`、`build-cpython.sh`、`extension-modules.yml`、`downloads.json` 在 `pbs.tar.gz` 中 |
| CPython 源 | 3.14.11 源码的 `Modules/_dbmmodule.c` 与两包版本文本对应；两份不同 CPython 许可文本均保留 | `Python-3.14.11.tar.xz`、运行包许可镜像 |
| certifi 数据 | pip 安装副本、`ensurepip` wheel、pip sdist 与 certifi 2026.10.23 tag 的 `cacert.pem`、MPL 告知和源码树对应；tag 提供 `Makefile`/`strip-non-ascii` | certifi tag 提交 `b60466c9…`；[源码包方案](portable-source-kit-v0.5.md) |
| PyYAML provenance | 四个 cp314 wheel（含两 Linux）查无 PyPI provenance，发布说明必须披露，不以自制证明冒充上游来源证明 | [发行说明](release-v0.5.md) |

## 3. 待负责人明确确认的事项

以下每项均未勾选；需写明依据，而不是仅引用本模板。

- [ ] **DB 对应源码范围：** 确认随附 DB 6.0.19、CPython 3.14.11、提供方补丁/构建配置及项目对应源是否完整覆盖 Berkeley DB 第 1–3 条所要求的模块和随附软件。尤其确认 `_dbm` 静态链接、标准库调用关系及是否还有第三方链接输入；如有遗漏，列明补充材料并暂缓分发。
- [ ] **源码交付与备用渠道：** 选择同 Release 附加源码资产或独立项目控制的免费渠道；确认对方可长期下载、无需登录/付费、保留原件许可，并同意在最终发布后按说明实测取用与校验。未落实前，本模板不签核发布可用性。
- [ ] **MPL 文件范围：** 确认 PBS 构建工具/补丁是否进入提供物及其 MPL 义务，certifi 在被 pip 内置/修改时的首选形式、证书数据来源版本与告知方式；保留原件文本及头注释，不把早期问答当成法律豁免。
- [ ] **告知完成判定：** 在最终发布提交重建两包后，核对实际哈希、许可索引、源码说明、备用渠道，再决定是否将 `third_party_notices_complete` 改为 true。该布尔值只表达负责人复核结论；法律适用有疑义时应保留 false 或记录条件后暂缓分发。
- [ ] **其他发布披露：** 确认 PyYAML provenance 缺口及 DSH 未验收范围在最终发行说明中披露。

## 4. 签核记录（由获授权人员填写）

| 字段 | 待填内容 |
|---|---|
| 复核人 / 角色（负责人或获授权顾问） | **未填写** |
| 日期（含时区） | **未填写** |
| 最终发布提交（40 位 SHA） | **未填写** |
| Linux ARM64 最终归档 SHA-256 | **未填写** |
| Linux x64 最终归档 SHA-256 | **未填写** |
| 是否附源码备用包；最终名称与 SHA-256 | **未填写** |
| 决定 | **[ ] 接受 [ ] 有条件接受 [ ] 拒绝**（均未选择） |
| 适用范围、条件、例外与后续期限 | **未填写** |
| 依据的最终证据链接 / 留档位置 | **未填写** |
| 是否允许更新 `third_party_notices_complete` | **未决定；保持 false** |

**签核完成前不得合并为已发布版本、打正式标签或分发。** 工程修改后须按新提交和新制品重新核对，不能沿用旧确认。
