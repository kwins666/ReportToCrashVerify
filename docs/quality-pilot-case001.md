# DQM v1 真实历史试评：Case-001（2026-12-22）

范围：仅用已有 curl 7.73.0 历史记录做离线质量审查。未运行目标、未合入修改原始案例、未生成触发输入。产出位于未跟踪的 `bench/quality-pilot-case001/`；原 `bench/case-001` 只读。此试评不把新结论称为旧漏洞裁决被技术性推翻。

## 结果

- 隔离新运行：`workspace/runs/20261222-110417`，`quality_policy=dqm-v1`，`fingerprint_mode=unbound`；原始 report 与 import mapping 重新导入。
- 静态评审原记录：`LIKELY_TRUE`。
- 冻结工程审查：Q01 UNKNOWN、Q02 PASS、Q03 PASS、Q04 PASS、Q05 PASS、Q06 UNKNOWN。
- 冻结实验审查：Q07 UNKNOWN、Q08 PASS、Q09 UNKNOWN、Q10 UNKNOWN、Q11 PASS、Q12 PASS、Q13 PASS、Q14 PASS、Q15 PASS；scope 为 IN_SCOPE。
- `rtc verdict` 首次：`REVIEW_REQUIRED`，`review_reasons=[QUALITY_REVIEW_REQUIRED]`，不持久化终态。
- 一个全新上下文审查者仅看已冻结意见和原始记录（不看历史裁决），确认五个缺口不能由现有材料闭合。
- 独立复核归档后 `rtc verdict`：`INCONCLUSIVE / NONE`，`persisted=true`，`review_reasons=[QUALITY_REVIEW_REQUIRED]`，保留五项缺口。
- Driver profile：`INSUFFICIENT_EVIDENCE`；动态证据资格：`REVIEW_REQUIRED`（不是 EXCLUDED）。`rtc validate` 通过；报告只含策略、画像、资格、原因码和绑定摘要。

结论：这些材料保留了真实的 ASan 异常现象、正常对照和版本标签；但不能自动满足 DQM 的所有关键证据项。尤其缺少 harness 编译/链接及二进制来源记录、有效栈上限证明、环境与运行关联、失败配置重复观测和独立来源说明。该结果让历史 `CONFIRMED` 在新质量门禁下需要复核，而不是宣称报告是误报。

## 试评发现的实际问题

1. **空文件引用与现行归档规则冲突。** 第一版冻结工程意见引用 0 字节 `compile-harness.log` 证实编译日志缺失；`rtc evidence` 因归档禁止零字节产物而拒绝。保留原件 `inputs/engineering-frozen-v1-rejected.json`；最终 `inputs/engineering.json` 仅去掉该引用，重新计算摘要后再归档。Q01 的未证明结论未变，独立复核也指出 configure.log 已记录 ASan flags，不能把“configure-args 不含 sanitizer”当作“没有 ASan 构建证据”；真正的缺口是 harness 链接和制品绑定。
2. **Driver 身份只覆盖一个文件。** schema 的 `driver_sha256` 只绑定 `driver_ref`（C 探针）；实际测试还包括 Python FTP fixture/调度器。它们被归档为 refs，但不在 Driver 身份摘要中。若它们影响测试正确性，应归入 Driver bundle 身份，而不是只作为普通引用。
3. **待复核时质量细节不可见。** 第一次 `verdict` 返回 `missing_info=[]`，只给通用原因码；五项具体缺口要等独立审查者写进 `independent_review.gaps` 才显示。用户无法仅靠 pending 输出知道补哪份材料。
4. **相同材料的审查结论不稳定。** 因首轮审查延迟，另起一个同样只读原始记录的实验审查者作冗余对照；它把 Q07 判 PASS，把 Q13、Q15 判 FAIL，并把 Q14 判 UNKNOWN。若采用该意见，G1 FAIL 会直接 `UNQUALIFIED/EXCLUDED`，而非本次归档采用的 `REVIEW_REQUIRED`。两者对“记录字段完整”与“记录足以证明构建/归因”的边界理解不同。必须明确每项 PASS/FAIL 的最低证据标准并做一致性校准，不把单次 Agent 输出当稳定测量。
5. **质量扩展较重。** 本次 26 个引用、472,527 字节，工程意见 + 9 项观察 + scope 均为人工组织。规则能跑通，但还没有便利的填写、预览、缺口反馈工具。不应先做大型平台，应先解决 1、3、4 这类直接阻塞可信使用的问题。

原始机器可读结果保存在 `bench/quality-pilot-case001/{verdict,verdict-final,validate-final,report}.json` 与对应 workspace；这些是本机验收材料，不进入 Git 夹具，也不是新的漏洞执行记录。

## 试评后的修复与回放

依据上述阻塞完成三项增量修改：待复核/最终结果的 `missing_info` 现在直接包含 `QUALITY_Q01_UNKNOWN` 等具体缺口；工程意见可用 `driver_files` 哈希绑定 C 探针与 Python harness 的完整 bundle；零字节日志通过 `zero_byte_refs` 显式记录审查观察，不再伪装成可归档的内容文件。没有放松非空归档和摘要校验。

使用同一批历史材料在 `workspace-v2` 新运行回放（输入 `inputs-v2`）：归档与报告成功，首次 `verdict` 直接返回五个缺口码 `QUALITY_Q01_UNKNOWN / Q06_UNKNOWN / Q07_UNKNOWN / Q09_UNKNOWN / Q10_UNKNOWN`；独立复核后仍为 `INCONCLUSIVE / NONE`，`validate=true`。这说明工具能给出可操作的复核列表，同时没有把未知项变成通过。本次回放仍使用相同审查意见；判据一致性的真实改善还需要多审查者独立校准，不能靠测试通过宣称已经解决。


独立审查一致性校准首轮完成后，题定 PASS/FAIL/UNKNOWN 边界仍暴露了一次 Q05 严重误判和一次 Q01 的 UNKNOWN/FAIL 混用，因此首轮未通过。随后在角色说明中补充“缺记录不等于反证”“记录错误不等于处理错误，Q05 与 Q06 可因同一事实同时 FAIL”，用未用过的一批旧 ASan 构建记录与同一 Driver 九个全新上下文做定向复测：Q01 为三路 UNKNOWN，Q05 与 Q06 为三路 FAIL，无严重误判。该结果仅支持定向澄清有效，不替代首轮九项完整校准，也未写入安装包样本或答案。
