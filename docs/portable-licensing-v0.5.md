# v0.5.0 便携包第三方许可告知（已采纳完整镜像方案）

2026-12-24 · 基线 `v0.4.0`（`3950a82`）· 状态：**Q5=A 完整 54 文件许可镜像方案已采纳并已实现生成器；非法律意见；复杂条款仍待负责人/法律复核，`third_party_notices_complete` 暂保持 false。**

## 1. 方案与实现状态

- 保持项目自身 `LICENSE`（Apache-2.0）与 `NOTICE` 不变；第三方告知不混入项目 `NOTICE`。
- 每个便携包顶层包含 `THIRD_PARTY_NOTICES`、`licenses/INDEX.json`、完整许可文本镜像；运行时原位许可不删除。`pip/_vendor` 原位副本与 dist-info canonical 文本比对相同后映射，不重复镜像第三次。
- 完整镜像 **54 文件 / 254,567 B**：上游固定提交根目录 25 份 `LICENSE*`（158,924 B） + 1 份 CPython stdlib `LICENSE.txt` + 22 份 pip/vendor 许可及 `AUTHORS.txt` + 6 份锁定 Python 包许可。唯一内容 52 个（含 AUTHORS），去重 252,438 B。
- 固定上游许可文本已作为纯文本资料入仓：[`packaging/third-party/python-build-standalone/20261215/`](../packaging/third-party/python-build-standalone/20261215/manifest.json)（25 份文本与逐文件 size/sha256；仅许可文本，不含源码/二进制）。逐字文本含原始换行，不对上游文本做格式化改写。
- 生成器 [`tools/portable_licenses.py`](../tools/portable_licenses.py) 已实现并集成到 [`tools/build_portable.py`](../tools/build_portable.py)：校验 runtime 归档摘要/成员、六 wheel 摘要/内容、上游 manifest 与 25 文本、原位/镜像一致性和精确计数；未知/缺失/不一致 fail closed。`tests/test_portable_licenses.py`、`tests/test_portable_build.py` 覆盖红绿与真实 54 文件构建。
- **限制：** 生成器实证的是“清单/文本一致且随包附带”，不构成法律意见或合规认证；`targets.json` 的 `third_party_notices_complete` 仍为 false，正式发布前由项目负责人及合资格法律顾问复核。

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

- **Berkeley DB：** `LICENSE.bdb.txt` 含“以可执行形式再分发须告知如何获取完整源码”等条件；最终二进制是否链接、源码获取途径需技术/法务确认。
- **MPL-2.0 根许可：** 当前保守纳入全部 25 份；其确切适用对象和是否需要源码对应义务需法务复核，未确认前不删减。
- **CPython 两份文本：** 内容不同，各自保留；不得互相替代。
- **未来变化：** 更改 Python/包/pip/裁剪或升级 runtime 必须重新生成并评审；移除 pip 时删除相应镜像/索引条目并更新计数，不能保留声明漂移。
- **授权边界：** 本方案不是法律意见；用户 Q4/Q5 决定只表示接受该工程方案并承担后续复核安排，不表示已完成法务审查或保证合规。`third_party_notices_complete` 仅在负责人/顾问复核后将 true。

仓库外详细盘点（`rtc-p0-license/`，未提交）含 `license-inventory.json`、来源许可清单与草稿；本文件与已入仓固定文本、生成器/测试为当前权威实现依据。
