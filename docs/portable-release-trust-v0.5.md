# v0.5.0 发布信任方案：Linux 制品、来源证明与发布门禁

2026-12-25 · 基线 `v0.4.0`（`3950a82`）· 状态：**分支五资产候选 attestation 已验证；immutable release 尚未启用/验证，正式发布门禁未完成。**

## 1. 决定与适用范围

- 正式支持为 Linux ARM64/x64、glibc ≥ 2.28；不发布 macOS 预构建包（见 [设计](design-v0.5.md) 与实施计划）。macOS 签名/公证不再阻断 v0.5.0 Linux 发行；若未来恢复 macOS 交付，须另开版本并满足 Apple Developer ID/公证条件。
- 采用完整发布门禁（Q7=A）：最终归档与 `SHA256SUMS` 生成 GitHub artifact attestation（SLSA provenance）；启用并实测 GitHub **immutable releases**，发布后验证 `gh release verify` / `gh release verify-asset`；最终摘要由 attestation 覆盖。
- 接受 PyYAML 4 个 cp314 wheel 无 PyPI provenance 的缺口（Q3=A）：用固定锁哈希、我方最终包 attestation、Release 验证与 `SHA256SUMS` 约束，发布说明明确披露；不声称 wheel provenance 全部验证。
- 发布节奏：先 `v0.5.0-rc.1` 预发布，验收后 `v0.5.0`；当前不创建标签、Release 或启用仓库设置，须到 Gate 3 单独授权。

## 2. 已实测的上游运行时来源

`gh attestation verify` 早先报 `no valid Sigstore verifiers could be initialized` 的原因不是证明无效，而是受限环境不能创建默认 `~/.cache/gh/.sigstore`。将 `XDG_CACHE_HOME` 指向可写临时目录后实测通过：

```sh
export XDG_CACHE_HOME="$(mktemp -d)"
gh attestation verify "$ASSET" \
  --repo astral-sh/python-build-standalone \
  --signer-workflow astral-sh/python-build-standalone/.github/workflows/release.yml \
  --source-digest e71e6429170678ded6b7c5033cb9a71254df6260 \
  --predicate-type https://slsa.dev/provenance/v1 --format json
gh release verify-asset 20261215 "$ASSET" -R astral-sh/python-build-standalone
```

- 四个固定 runtime（release `20261215`，commit `e71e642…`）均通过 SLSA provenance 与 Release 资产关联验证；负例（改文件、错 signer）按预期失败。
- 上游证明中的 `runnerEnvironment=self-hosted` 是上游事实；`--deny-self-hosted-runners` 不能套在上游运行时上，只适用于我方由 GitHub 托管 runner 构建的最终制品。
- 证明只表明构建来源/字节绑定，不表明无漏洞或运行验收。最终构建会重新校验固定输入。

## 3. 本项目最终制品的 attestation 与 Release 门禁

[`release-build.yml`](../.github/workflows/release-build.yml) 已在 `99e46c9` [运行通过](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800955)：构建两个原生归档及源码备份包（共四个下载插件/文件），汇总五个最终资产，全部生成并验证 attestation。首次 `b75ef0d` 尝试在 finalize 因未导出 `RTC_VERSION` 失败；`99e46c9` 已修复环境并加回归测试。契约/证明通过不表示许可已签核。

1. **Build job（仅 `contents: read`）**：原生 `ubuntu-24.04-arm` / `ubuntu-24.04` 矩阵；`fetch_portable_inputs.py` 校验固定 runtime/wheels；`build_portable.py --source-commit "$GITHUB_SHA" --source-clean` 从干净工作树构建；`check_portable_archive.py` 独立检查并运行 Rocky 8 离线 smoke；上传候选归档。
2. **Source backup job（仅 `contents: read`）**：在 `ubuntu-24.04` 上以 `fetch_portable_inputs.py --sources-dest` 获取六个固定上游源码输入；`source_kit.py build` 绑定 `$GITHUB_SHA` 与版本生成确定性源码包及 sidecar；`source_kit.py check` 独立检查后上传 `rtc-source-kit` 制品。源码包的 `review_status` 固定为 `pending`，不表示验收通过。
3. **Finalize job（仅该 job 有 `id-token: write`、`attestations: write`）**：下载候选归档及源码包共四个文件；核对计数、两包结构及源码包；源码包检查器校验外层摘要、成员、清单、固定源码摘要和 gzip 完整性，sidecar 通过 `sha256sum -c`；生成仅含两个便携归档的 `SHA256SUMS` 并验证；`actions/attest`（固定 commit `1e69…`）对 `dist/*` 五个最终资产生成 SLSA provenance；用 `gh attestation verify --repo kwins666/ReportToCrashVerify --signer-workflow .../release-build.yml --source-digest <SHA> --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners` 逐项验证；上传最终资产。
4. workflow **不执行**标签、Release 或仓库设置；发布动作在 Gate 3 单独确认后执行。正式发布前必须确认仓库已启用 immutable releases（`v0.4.0` 当前 `immutable=false` 且 `gh release verify v0.4.0` 失败），并对最终 Release 逐资产实测 `gh release verify` / `verify-asset`。未启用/未验证时只能宣称 artifact attestation，不能宣称 immutable release/release attestation。
5. `SHA256SUMS` 在最终字节确定后生成并被 attest，仅列两架构归档；它是完整性校验，不是发布者身份。源码包及其 `.sha256` 是独立资产，也由声明覆盖但不列入 `SHA256SUMS`，安装用户无需下载。安装/升级文档要求先验证来源 attestation/Release，再校验相关摘要。

## 4. 其余来源与完整性事项

- **PyPI provenance：** 2026-12-24 查询 24 个锁定 wheel：20 个 Integrity API 返回 200（仅可得性，未做密码学验证），4 个 PyYAML cp314 wheel 返回 404。Q3=A 决定已记录；最终发布说明必须披露，不称所有 wheel provenance 已验证。
- **wheel 完整性：** 24 个 wheel 的文件名/平台标签/size/sha256 已固定在输入契约和锁定副本，实际下载重算一致；构建时再次验证后提取。
- **本机工具：** 无 cosign/sigstore CLI；未安装。GitHub CLI 自带 attestation 验证可用；不要求额外付费工具。
- **证明范围：** [分支证明](https://github.com/kwins666/ReportToCrashVerify/attestations/86665855) 覆盖 `99e46c9` 两架构归档、`SHA256SUMS`、源码备份包及独立 sidecar，共五个文件，不证明正式 Release。失败或缺少可信根时停止发布。

## 5. 状态清单

| 项目 | 状态 |
|---|---|
| 上游四固定 runtime SLSA + Release 验证 | **PASS（实测）** |
| 本机 Apple Developer 身份/公证 | 不适用（Q1 不付费；v0.5.0 暂停 macOS 预构建） |
| 本机 artifact attestation / 最终制品 | **五资产分支通过**：重建五文件与证明摘要一致，逐项 `gh attestation verify` 成功；正式发布制品待验证 |
| immutable release / `gh release verify` | **BLOCKED（未启用/未实测；需 Gate 3）** |
| 最终 `SHA256SUMS` | 分支通过（只列两架构归档）；正式发布须重新生成和验证 |
| 源码备份包与 sidecar | 分支生成/校验/证明通过；`review_status=pending`，正式发布及许可复核待完成 |
| Linux 最终归档结构/许可/原生 smoke | 分支双包结构与原生 glibc 2.28 流程通过，见[验收记录](acceptance-v0.5.md)；不替代许可复核 |

详细实测记录保存在仓库外研究证据（`rtc-p0-trust-policy/`、`rtc-p0-native/`、`rtc-v050-*`）；未提交临时二进制或私有路径。
