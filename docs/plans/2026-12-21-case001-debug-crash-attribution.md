# Case-001 Debug Crash Stack and Attribution Implementation Plan

> Use the existing test-driven and subagent-driven workflow; this is an operational evidence plan. No product source change is planned unless execution exposes a concrete defect.

**Goal:** 在真实 case-001 上取得带 libcurl `file:line` 的 ASan 栈，更新证据与报告，并完成一次独立归属审查。

**Architecture:** 复制原 ASan 运行状态，只启用 curl debug build；先验证 DWARF 与行号，再原规模复现。只有通过门槛的新 run 才生成 `CASE001-DYNAMIC-004`。旧证据、旧日志和其他 finding 不动。

## 固定约束

- 工作树：`${PROJECT_ROOT}/.worktrees/v0.3-docker-validation`，feature 分支。
- 真实材料：`${PROJECT_ROOT}/bench/case-001`；不要提交到 feature 分支。
- 沿用原来源、探针、ASan runtime、栈限制 8192 KiB、条目数和输入。除 debug build 选项外不改构建变量；首次失败就停止，不追加优化级别等试验。
- 新输出仅写 `bench/case-001/lab/results/asan-debug/`，不覆盖 `lab/results/asan/`。
- ASan 原始帧自带的源码位置是首选。本轮不新增自动符号化服务或 `source_annotations` 字段。

## Task 1: 记录基线并准备独立结果目录

1. 记录 Git HEAD、旧日志/记录摘要、Docker image/container 配置、源码快照摘要、探针摘要、environment-evidence；确认旧目录逐字未改。
2. 在一个新的可写层/tmfs 中重建；旧容器/镜像不作修改。镜像、源码、探针、输入、ASan 环境变量和资源限制与旧运行匹配。将所用命令行、环境变量、源码摘要写入新结果目录，并用可读的 diff 证明与旧配置相比只启用 curl debug build。
3. 预期：旧目录摘要不变；新目录为空且路径不跟随符号链接。若无法证明只改了 debug build，停止。

## Task 2: 只启用 debug build 的构建与调试信息门槛

1. 保留原 configure/ASan 参数，加入 curl 的 `--enable-debug`，运行 configure；记录最终摘要及原始 `configure.log`/exit marker。
2. 确认最终 CFLAGS 同时含 `-g`、`-fsanitize=address`、`-fno-omit-frame-pointer`；否则停止。用 `readelf` 确认二进制有 DWARF `.debug_info`/行号信息，用 `addr2line -f -C` 抽查 `wc_statemach` 地址解析到 `lib/ftp.c:<行号>`。若仅有符号、无行号，不继续运行/归档。
3. 保存 build 日志、产物摘要、二进制/镜像身份和校验命令的实际输出。构建缓存不能把旧无 `-g` 对象复用到新 build。

## Task 3: 单变量原规模复现

1. 仅在 Task2 全部门槛通过后，按旧配置、8192 KiB、原 100000 条输入和相同探针行为运行；保留控制运行、时间、returncode 和 signal 的原始记录。若原运行有其他对照组，在资源允许时照原样执行，不为了得到预期结果改动输入。
2. 日志质量门槛：原始 ASan 有 `ERROR: AddressSanitizer: stack-overflow`、对应 SUMMARY、交替出现的 `wc_statemach` 递归帧，并至少一个 libcurl 帧含 `/.../lib/ftp.c:<行号>`；优先核对已知 3857、3895 附近位置。只显示 sanitizer runtime、没有项目源码帧，不算成功。
3. **失败分支：** 如果构建通过但没有同一栈溢出、行号缺失或输出不稳定，记录失败及差异，停止 Task4–5。不创建动态证据，不改 verdict/report。提出新的单变量假设交给用户，不自动继续。

## Task 4: 用新调试 ASan 记录生成合格证据

1. 复制旧 `CASE001-DYNAMIC-003` 的语义作为模板，创建新的 `CASE001-DYNAMIC-004`；保持旧 003 摘要和归档不变。`source_log_ref` 必须指向新日志。
2. 原始 `error_text`、`head_frames`、`summary_text` 逐字来自新日志；若使用 `tail_frames`，只选原文最后帧。按现有 249 帧规则与原摘录上限保存归档记录/ manifest。核对源行号、SPAN、摘要与归档校验。
3. 重新运行 `rtc evidence` 归档 004（保留旧归档），重新 `rtc verdict FIND-001`。要求最终仍是 `CONFIRMED`，记录新的动态证据绑定与 `rows_sha256`，不得修饰旧证据或手工修改 verdict 文件。
4. 重新生成中英文报告和 `validate`。检查公开 row 的 crash_stack 为 `head20-v1`，存在 `lib/ftp.c:<行号>`、不含无项目源码的旧摘录、旧尾帧、原始 callback 日志或整份日志。旧 `CASE001-DYNAMIC-003` 仍完整可读。

## Task 5: 真实独立归属审查

1. 从更新后的真实运行调用 `attribution_store.blind_bundle_bytes`，只把匿名 bundle 及摘要交给一个全新的独立 reviewer 上下文；映射表保留在宿主。使用 `agents/crash-attribution-reviewer.md` 角色说明。
2. 另一个带完整上下文的执行者意见提供 EXECUTOR attribution opinion；盲审员仅根据匿名包独立提交 BLIND opinion。两次输入冻结后使用 `rtc attribution compare`，不可在盲审前泄露执行者归责意见或 verdict。
3. 若一致为 `TARGET`/其他归属，记录 `AGREED`；双方 `UNDETERMINED` 记录为未知。存在分歧则保留 `ATTRIBUTION_CONFLICT` 为人工待办，不自动编造人工裁定。任何意见都引用当前材料快照，记录真实独立上下文，不以同一上下文或伪身份冒充盲审。
4. 重新生成报告，核对公开归属意见含状态和可公开依据，无 private_reason、原始记录 ID、actor 或其他私有信息。`validate` 仍须通过。

## Task 6: 交付与最终检查

1. 以实际结果逐一记录：最终 verdict、动态证据 ID、源码帧样本及行号、report 文件摘要、attribution 状态、validate/test 输出。不要预先保证调试构建一定会复现。
2. 对新增文件做 diff/摘要检查，确认旧证据未修改、无全量日志进入报告，feature 分支无真实 bench 产物。运行相关单元测试和 `git diff --check`；本轮若是失败分支，应停在没有新证据和报告的阶段，不能伪报成功。
3. 汇总已验证事实、仍待人工裁定的冲突（如有）和下一步。未经授权不合并或推送 feature 分支。
