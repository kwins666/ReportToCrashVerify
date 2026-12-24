# v0.5.0 发布信任方案：来源证明、macOS 签名/公证与发布门禁

2026-12-24 · 基线 `v0.4.0`（`3950a82`）· 状态：**方案草案，待项目负责人确认；发布信任门禁 BLOCKED。**

本文区分已经实测的结果、需要用户凭据/授权的事项和尚未执行的步骤。它不修改 P0 当前 `BLOCKED` 结论，也不授权打标签、发布或访问真实钥匙串。

**决策记录（2026-12-24）：** Q3=A — 接受四个 PyYAML cp314 wheel 缺少 PyPI provenance 的缺口，以固定锁哈希、我方最终包 artifact attestation 和最终 `SHA256SUMS`/Release 验证约束，并在发布说明明确记录，不声称 PyYAML provenance 已验证。Q2 尚未确认付费与提供凭证；Apple Developer Program 未购买、未申请证书。原生 x64 环境补证与 P0 总体状态见 [P0 可行性记录 §8.3](portable-feasibility-v0.5.md#83-原生-x64-github-runner-补证2026-12-24)。

## 1. 已实测：上游运行时 provenance 可以验证

此前 `gh attestation verify` 失败是因为受限环境不能在默认 `~/.cache/gh` 创建 TUF 缓存，不是证明无效。把 `XDG_CACHE_HOME` 指向可写临时目录后，四个固定运行时归档（tag `20261215`、提交 `e71e6429170678ded6b7c5033cb9a71254df6260`）均通过：

```sh
export XDG_CACHE_HOME="$(mktemp -d)"
gh attestation verify "$ASSET" \
  --repo astral-sh/python-build-standalone \
  --signer-workflow astral-sh/python-build-standalone/.github/workflows/release.yml \
  --source-digest e71e6429170678ded6b7c5033cb9a71254df6260 \
  --predicate-type https://slsa.dev/provenance/v1 --format json
gh release verify-asset 20261215 "$ASSET" -R astral-sh/python-build-standalone
```

- 四个运行时各通过 1 条 SLSA provenance 验证；签名身份来自 GitHub OIDC、发布工作流 `release.yml@refs/heads/main`、固定源提交和 Rekor 时间戳。
- 四个运行时同时通过 Release 资产关联验证（`gh release verify-asset`）；`gh release verify 20261215` 也通过。SLSA provenance 与“资产属于该 Release”是不同声明，应分别验证。
- 负例（篡改文件、错误 signer workflow）验证失败。上游运行时证明中的 `runnerEnvironment=self-hosted` 是上游实际属性；不能把 `--deny-self-hosted-runners` 套在上游运行时上。若我方使用 GitHub 托管 runner 构建，可对我方最终制品施加该约束。
- 证明只说明构建来源和字节绑定，不说明源码无漏洞或原生运行通过。上游自行托管 runner 是需接受的上游信任假设。

### 1.1 其他来源依赖

- **PyPI wheel provenance：** 2026-12-24 查询 PyPI Integrity API，24 个锁定 wheel 中 **20 个**返回 200（每文件 1 个 provenance bundle）；四个 `PyYAML 6.0.5` cp314 wheel（`darwin-arm64`、`darwin-x64`、`linux-arm64`、`linux-x64`）返回 404，无 provenance。本次仅确认可得性，未做密码学验证（本机无 cosign/sigstore 等工具，未安装）。
- **已决定（Q3=A）：** 接受“锁哈希 + 我方最终包 attestation + 记录 PyYAML 上游 provenance 缺口”；最终发布说明须明确记录，不把 20/24 可得或缺失的 4 个写成已验证。若未来变更该决定，可改从源码构建 PyYAML 并重新锁定/测试。
- **我方可发布物尚未生成：** 没有最终发行包、`bin/rtc`、`SHA256SUMS` 或本项目 artifact attestation；`v0.4.0` 的 Release `immutable=false` 且 `gh release verify v0.4.0` 失败。v0.5.0 若承诺 Release attestation，须先由管理员启用/确认 immutable releases 并对测试 Release 实测。

## 2. macOS：签名、公证与 Gatekeeper

### 2.1 当前实测事实

- 本机 `security find-identity -v -p codesigning`：**0 valid identities**。
- 当前 `darwin-arm64` 运行时 72 个 Mach-O 均为 ad-hoc/linker-signed；`codesign --verify --strict` 通过只证明 ad-hoc 完整性，不是可信发布身份。
- `spctl -a -vvv -t execute` 对 `python3`/`python3.14` **rejected（rc 3）**；`spctl -a -t open --context context:primary-signature` 对 tar.gz 也 rejected。
- 下载的归档仅有 `com.apple.provenance`、无 `com.apple.quarantine`；真实浏览器下载后的带 quarantine 首启仍为 `NOT_RUN`。
- `xcrun stapler validate/staple` 对 tar.gz 或独立 Mach-O 均为 rc 66：tar.gz 不能被公证或装订；独立可执行文件也不被 stapler 支持。
- Apple 公证接受 UDIF 磁盘映像（DMG）、已签名 flat installer 包或 ZIP；stapler 支持 DMG、已签名可执行 bundle、signed flat installer package，不支持 tar.gz/ZIP/独立 Mach-O。参见 [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) 与 [customizing workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)。

### 2.2 推荐路线（需要用户批准并准备凭证）

1. **格式：** 将 macOS 正式发行从 `.tar.gz` 改为 **已签名、公证、staple 的 `.dmg`**（或经评审的 signed flat `.pkg`）。这是对已确认的四平台发行格式的设计变更，须明确批准后写入设计与构建计划。
2. **签名：** 申请 Apple Developer Program，并使用 **Developer ID Application** 证书对最终发行树内所有 Mach-O（Python 解释器、dylib、原生扩展等）逐一签名并加安全时间戳；若启用 Hardened Runtime，须验证 `_yaml`、`rpds` 等扩展加载与最小 entitlement。
3. **公证/装订：** 构建 UDIF DMG，先用 Developer ID 签 DMG，再 `xcrun notarytool submit --wait`；成功后 `xcrun stapler staple` 与 `validate`。
4. **真机验收：** 在干净 macOS 用户环境用真实浏览器下载（带 quarantine），复制/安装后分别在有网与断网状态执行 `rtc`，记录 Gatekeeper 提示、`spctl` 结果、首次启动与恢复；不能只测未带 quarantine 的本地目录。
5. **校验和顺序：** 所有最终签名字节（含 DMG 与内部文件）确定后才生成 `SHA256SUMS`，再对最终资产做 attestation/Release 验证。

### 2.3 无凭据时不得越过的边界

- 当前没有签名身份与公证凭证，因此无法执行上述签名/公证；macOS 正式发布保持 **BLOCKED**。
- 不得宣称 ad-hoc、自签证书或 `SHA256SUMS` 能让 Gatekeeper 信任；不得要求用户全局关闭 Gatekeeper；不得把 tar.gz 写成已公证或已 staple。
- 清晰标注的降级选项仅有：暂停 macOS 正式发行（需要更改已确认范围）或提供明确标为 **unsigned / notarized NOT_RUN** 的开发者预览包（不满足“复制即用”的稳定承诺）。两者均需用户重新确认。

### 2.4 需要的用户输入

- 是否批准 macOS 正式 artifacts 从 tar.gz 改为签名/公证 DMG。
- Apple Developer Program 账号/Team ID、Developer ID Application 证书与私钥、公证凭证（App Store Connect API key 或 Apple ID app-specific password），通过安全通道提供给受控发布环境，不进入仓库/日志。
- 或明确选择暂停 macOS 正式发行 / 仅发布未签名预览。
- **费用（尚未支付/申请）：** Apple Developer Program 为年度收费会员；官方说明为 **US$99/年**，中国大陆 Apple Developer App 页面显示 **¥688/年**（自动续期，按当地币种结算；非营利、合资格教育机构或政府组织可申请费用豁免，个人项目通常不适用）。费用和续期由项目负责人自行决定与购买；本报告不代办。参考 [Apple 注册帮助](https://developer.apple.com/help/account/membership/program-enrollment) 与 [Apple 中国帮助](https://developer.apple.com/cn/help/account/membership/enrolling-in-the-app)。

## 3. Linux、校验和与推荐发布门禁

`SHA256SUMS` 证明下载字节与摘要一致，不是独立发布者身份；GitHub artifact attestation 在验证后绑定摘要到仓库、工作流和提交；Release attestation/immutable release 验证资产集合与不可变性；它们都不替代原生测试、代码审查或 Apple 公证。

门禁顺序（在 P5/P6 实现后执行，当前仅为方案）：

1. **T0 构建：** 仅从受审提交与固定摘要输入，在 GitHub 托管 runner 上生成最终资产；不使用长期凭据。
2. **T1 最终制品 attestation：** 对最终 `.tar.gz`/`.dmg`/`SHA256SUMS` 按固定 commit SHA 生成 SLSA provenance；对本项目使用 `gh attestation verify --repo kwins666/ReportToCrashVerify --signer-workflow ... --source-digest <SHA> --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners`。
3. **T2 Release 验证：** 启用并测试 immutable releases 后，执行 `gh release verify` 与逐资产 `gh release verify-asset`；未启用前只能承诺 artifact attestation。
4. **T3 macOS：** 完成签名/公证/staple 与真实 Gatekeeper 验收；此前 macOS 不满足正式发布门禁。
5. **T4 校验和：** 在签名字节最终确定后生成 `SHA256SUMS` 并随包 attest；用户先验证来源/attestation，再校验摘要。
6. **T5 wheel provenance：** 对 PyYAML 4 个缺失 provenance 的 wheel 作出明确决策并记录；其余 20 个的 PyPI provenance 若声称验证，须补做密码学验证。
7. **T6 失败关闭：** 任何验证失败、可信根不可获取、所需的签名/凭据缺失时停止发布，不跳过门禁。

## 4. 状态汇总

| 项目 | 状态 |
|---|---|
| 四平台上游运行时 SLSA provenance | **PASS（实测 4/4）** |
| 上游运行时 Release 资产关联（`gh release verify-asset`） | **PASS（实测 4/4）** |
| 本机 Developer ID 身份 | **BLOCKED（0 identities）** |
| 当前 macOS runtime 的 Gatekeeper 接受 | **FAIL（`spctl` 拒绝）** |
| macOS 签名/公证/装订与 quarantine 首启 | **BLOCKED / NOT_RUN** |
| PyPI wheel provenance 可得性 | **20/24 可下载；PyYAML 4 个 404；未做密码学验证** |
| 本项目 v0.5.0 最终资产的 artifact attestation | **BLOCKED（最终包与工作流未实现）** |
| 本项目 immutable release / release attestation | **BLOCKED（v0.4.0 未启用；需管理员决定）** |
| 最终 `SHA256SUMS` | **NOT_RUN（无最终资产）** |

详细命令、负例与外部证据索引保存在仓库外研究记录 `rtc-p0-trust-policy/RELEASE_TRUST.md`（未提交）；本文件是可审计的仓库内方案摘要。
