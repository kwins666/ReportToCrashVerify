# v0.5.0 第三方许可复核记录（工程 / 法律双层，未签核）

**当前状态（2026-12-25）**

| 轨道 | 状态 | 负责角色 | 边界 |
|---|---|---|---|
| 工程复核 `engineering_review` | **PENDING — 未签核** | 发布负责人 / 代码所有者 | 确认取证、制品、告知文件与交付条件；**不是法律意见** |
| 法律复核 `legal_review` | **NOT_OBTAINED — 未取得** | 合资格法律顾问 / 组织授权法务 | 评估 DB、MPL、certifi 等法律适用与义务 |
| `third_party_notices_complete` | **false** | 最终发布判定 | 两条轨道均完成并列明依据前保持 false |

本文是内部发布门禁记录，不是法律意见、法定证书或对合规的保证。工程复核通过不能填成“法律复核通过”；未取得法律意见时应如实记录，而不是把两条轨道合并成一次签名。当前没有人员填写或签核。

## 1. 当前审查对象与证据

- 已通过五资产双架构 CI 的候选提交：`99e46c9bbbdd592ecf1b888d4bc225ba420fb760`；[构建 51748800955](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800955)、[离线矩阵 51748800903](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800903)、[来源证明 86665855](https://github.com/kwins666/ReportToCrashVerify/attestations/86665855)。两包均为 `0.5.0-rc.1`，ARM64 53,781,556 B、SHA-256 `7fe96aef5932a2e0b2e75e4a43ea3c4c054afbce872b0fb9687f7adbc2ece990`；x64 68,988,338 B、SHA-256 `9c76c3e3975cc82e03db1e75b720a5a0f8d90061b65e2edf0a375df18efa3133`。
- 该候选每包装有 54 份许可/署名镜像、`THIRD_PARTY_NOTICES` 五份源码取得说明及可选备份包说明。详细追溯见[许可记录](portable-licensing-v0.5.md)与[源码取得说明](portable-source-access-v0.5.md)。
- [`portable-source-kit-v0.5.md`](portable-source-kit-v0.5.md) 将 certifi 官方 GitHub 标签归档补入六项源码备份，并接入五资产发布流程及证明：`rtc-0.5.0-rc.1-source-kit.tar.gz` 为 63,240,124 B、SHA-256 `452da1fa2252e715852925834e4d2f8b3dc6b7aa6277fe3809f9acdb2772972e`；独立 sidecar 99 B、SHA-256 `31552af3f4e1bc0221a56e929bbd7f109c2494ebb2d37d95bdda5a89961bbd48`。五文件通过同一来源证明验证；正式 Release 尚未创建。
- 本地重建五文件与证明页摘要一致，断网 Linux 容器完成 sidecar、包内校验、篡改及截断拒绝；完整记录见[验收 §8.4](acceptance-v0.5.md#84-五资产发布契约验收2026-12-25最新候选-99e46c9)。
- 复核工具：[`portable_licenses.py`](../tools/portable_licenses.py)、[`check_portable_archive.py`](../tools/check_portable_archive.py)、[`source_kit.py`](../tools/source_kit.py) 及对应测试。`third_party_notices_complete=false` 是机器可读清单和检查器的安全默认值；没有下列完整记录不得改为 true。

## 2. 已核对的工程事实（可供两条轨道使用，不代替判断）

| 项目 | 工程结论 | 证据 |
|---|---|---|
| Berkeley DB | 两架构 `_dbm` 模块均静态包含 Berkeley DB 6.0.19；未见 `libdb` 动态依赖 | 候选归档；[许可记录 §5–6](portable-licensing-v0.5.md) |
| DB 构建与补丁来源 | 固定提供方提交选择 `bdb`、链接 `db`、以 `--disable-shared` 构建；下载清单锁定 6.0.19 | PBS `build-bdb.sh`、`build-cpython.sh`、`extension-modules.yml`、`downloads.json` 在 `pbs.tar.gz` 中 |
| CPython 源 | 3.14.11 源码的 `Modules/_dbmmodule.c` 与两包版本文本对应；两份不同 CPython 许可文本均保留 | `Python-3.14.11.tar.xz`、运行包许可镜像 |
| certifi 数据 | pip 安装副本、`ensurepip` wheel、pip sdist 与 certifi 2026.10.23 tag 的 `cacert.pem`、MPL 告知和源码树对应；tag 提供 `Makefile`/`strip-non-ascii` | certifi 提交 `b60466c9…`；[源码包方案](portable-source-kit-v0.5.md) |
| PyYAML provenance | 四个 cp314 wheel（含两 Linux）查无 PyPI provenance，发布说明必须披露，不以自制证明冒充上游来源证明 | [发行说明](release-v0.5.md) |

## 3. 工程复核（发布负责人 / 代码所有者）

本轨只确认工程可验证事实、发布制品完整性、告知文件是否按方案打包、源码及备用渠道是否准备和可操作；**不判断法律适用，也不出具法律意见**。未选决定时状态为 `PENDING`。

- [ ] **工程事实和范围记录：** 对照 §2 检查最终提交对应的制品、54 份许可镜像、模块声明、源码归档与 6 项内容，记录未覆盖的问题。法律范围有疑时转 §4，不在此自行认定。
- [ ] **制品完整性与来源：** 对最终提交重跑构建/检查，确认五资产大小、SHA-256、来源证明、`SHA256SUMS` 仅含两架构归档及源码包 sidecar 规则；确认 DSH 真实模型交互等独立门禁没有被本条误写成通过。
- [ ] **源码和告知交付准备：** 确认同 Release 的源码包及 sidecar 会被提供、无需登录/付费、许可原件不改写；确认是否实际发布后再验收下载。未发布前不得记“已可长期下载”。
- [ ] **已知限制披露：** 在发行说明中披露 PyYAML provenance 缺口、未取得法律复核（若 §4 仍为 `NOT_OBTAINED`）、DSH 验收范围及任何条件。签核不能消除这些限制。

**工程复核决定（由发布负责人填写；当前未填写）**

| 字段 | 当前值 / 待填内容 |
|---|---|
| 状态 | **PENDING**（可选：`APPROVED` / `APPROVED_WITH_CONDITIONS` / `REJECTED`） |
| 复核人及角色 | **未填写**（姓名或可验证 GitHub 账号；仅工程角色） |
| 日期（含时区） | **未填写** |
| 最终候选/发布提交（40 位 SHA） | **未填写** |
| 最终五个资产大小与 SHA-256 | **未填写**（可引用证据链接） |
| 决定 | **[ ] APPROVED [ ] APPROVED_WITH_CONDITIONS [ ] REJECTED**（均未选择） |
| 条件、适用范围与例外 | **未填写** |
| 证据链接 / 留档位置 | **未填写** |

工程复核只对本轨事实和上述制品有效；更改源码、运行时、依赖、告知或发布提交后需重新核对。

## 4. 法律复核（合资格法律顾问 / 组织授权法务）

本轨由具有相应资格的人员或组织明确授权的法务完成，不能由工程测试、AI 或普通发布负责人代签。法律意见可能涉及保密信息；可记录意见的保管位置、版本/摘要和范围，不必把全文提交到公开仓库。

**当前状态：`NOT_OBTAINED` — 尚未取得法律意见。**

待法律复核的问题（回答及依据由复核人填写，工程结果仅供参考）：

- [ ] **Berkeley DB 第 1–3 条：** 对 `_dbm` 静态包含的 6.0.19，DB、CPython、提供方补丁/构建配置、项目源及任何其他随附软件的对应源码范围是否满足条件；源码提供方式、费用/获取条件及保留声明是否足够。
- [ ] **MPL-2.0：** PBS 文件与 certifi 证书数据/工具各自适用哪些文件；现有许可文本、源码头、标签归档、修改历史及告知是否满足；是否有额外源码或声明义务。
- [ ] **其他告知与披露：** 54 份镜像和发行说明中的 PyYAML provenance 缺口、DSH 未验收等表述是否充分；是否有其他未列第三方权利。
- [ ] **条件与后续：** 如需补充材料、限定分发对象或改写告知，列明可执行条件；如适用法域/业务模式有额外要求，记录在意见中。

**法律复核记录（当前未填写）**

| 字段 | 当前值 / 待填内容 |
|---|---|
| 状态 | **NOT_OBTAINED**（可选：`IN_REVIEW` / `REVIEWED_ACCEPTED` / `REVIEWED_WITH_CONDITIONS` / `REVIEWED_REJECTED`） |
| 复核人、资格与所属机构/授权关系 | **未填写** |
| 日期（含时区） | **未填写** |
| 审查范围、法域及依据材料 | **未填写** |
| 结论及条件/例外 | **未填写** |
| 书面意见位置及摘要/版本 | **未填写**（可存组织内部受控位置；不要伪造存放） |

**知情自担记录：** 如未取得法律意见，只能在本节如实记为 `NOT_OBTAINED`，并可另记“由获授权发布主体知情承担未取得法律意见的风险：人员/角色、日期、范围、条件”。该记录**不是法律复核结果**，不能填成 `REVIEWED_ACCEPTED`，也不能自动使 §5 的布尔值变为 true；是否允许发布属于组织政策/授权决定，不由模板代替。

## 5. 最终判定与用法示例

**实际填写示例（仅为格式示例，不生效，当前状态仍是 §3/§4 顶部所示）**

```text
工程复核：APPROVED_WITH_CONDITIONS（发布负责人，日期…；条件：最终 Release 必须附源码包及 sidecar，并完成下载验证）
法律复核：NOT_OBTAINED（未取得法律意见）
third_party_notices_complete：false
发布决定：暂缓发布，待法律复核 / 或由获授权主体另行决定风险承担
```

如已取得法律复核，应把意见的范围、结论、条件和留存位置填入 §4，不得只写“法务已看”。若法律复核为 `REVIEWED_REJECTED`，不得发布该范围。

**最终判定（仅在 §3、§4 及最终发布核对完成后填写）**

| 字段 | 当前值 / 待填内容 |
|---|---|
| 最终发布提交及五资产摘要已核对 | **未填写** |
| 工程复核已闭合 | **否**（当前 PENDING） |
| 法律复核已闭合 | **否**（当前 NOT_OBTAINED） |
| `third_party_notices_complete` | **false** |
| 发布决定及授权主体 / 日期 | **未填写；未授权发布** |

`third_party_notices_complete` 只有在 **工程复核已通过且条件已关闭、法律复核已按可接受结论完成并记录、最终制品与发布提交核对完成** 后才可改为 true。法律意见未取得时保持 false，并按组织政策决定是否暂停发布。该布尔值仍是内部工程门禁，不等于对第三方的法律认证；修改源码、运行时、依赖、许可告知或发布范围后需重新复核。

**留痕方式：** 填写本文件并提交，或用可验证的 GitHub 账号在 PR 中写明角色、日期、决定与条件并链接本文件；公司/组织应使用有权人员的记录。签核不替代发布、不可变 Release、DSH 宿主及其他门禁，也不表示没有法律风险。
