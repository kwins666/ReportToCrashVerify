# DQM v1 审查一致性校准 Implementation Plan

> **For Claude:** Use `${SUPERPOWERS_SKILLS_ROOT}/skills/collaboration/executing-plans/SKILL.md` to implement this plan task-by-task.

**Goal:** 用真实历史工程记录检验九项 DQM 判据能否被稳定、正确地执行，并区分材料、判据和审查执行造成的分歧。

**Architecture:** 协调者分开保管来源、私有预期和盲审包。首轮六包各三路独立评价，另用三路做 Case-001 脱敏一致性回放；全部结果锁定后再揭盲。只做离线记录审查，不接入生产裁决。

**Tech Stack:** Markdown、JSON、CSV、Python 3 标准库、SHA-256、独立上下文。

---

**状态：首轮完整校准未通过；判据澄清后完成三项目标定向复测，定向门槛通过，但不等于完整校准通过。** 私有结果分别在 `$CAL/private-results/final.md` 与 `$CAL/round-2/private-results/final.md`。计划基线为 `feature/v0.4-verification-quality` 的 `4ca6ffa`。使用 @executing-plans 分批复核，结束前使用 @verification-before-completion。每个勾选项是一个操作，材料整理与审查按包重复。

## 1. 确认范围和隔离条件

**只读参考：** `docs/design-v0.4.md` §4.2、`skills/report-to-crash-verify/agents/driver-reviewer.md`。不向审查者提供含案例答案的原文、试评报告或本计划。

- [x] 在 v0.4 工作树运行 `git status -sb && git rev-parse --short HEAD`，核对基线；若版本变化先记录差异，不覆盖已有工作。
- [x] 与用户确认可使用的历史工程材料和私有存储位置。以下路径相对于新建、受控、仓库外的工作目录 `$CAL`。不写入原案例、旧运行、安装包或测试夹具。
- [x] 私有区 `private/` 仅协调者可读。每位审查者只接收一份只读包和无答案的判据文本，不继承本对话，不能访问其他目录。若宿主无法限制读取，改用仅提供所需片段的隔离会话；仍无法隔离则暂停，不以提示词代替访问控制。
- [x] 仅审查已有工程记录的充分性、出处与一致性。禁止执行目标、重建输入、挖掘漏洞或重新判断漏洞真假。Q14 只看已有归因声明是否有可追溯引用，不做技术归因调查。无法安全脱敏则停用该片段。

**检查点：** `private/protocol.md` 记录授权范围、版本、隔离方式、模型配置和批次编号。无隔离或无授权不得进入取样。

## 2. 选样与冻结

**创建：** `private/sources.csv`、`private/key.csv`、`private/reserve.csv`、`private/assignment.csv`、`packs/<id>/brief.json`、`packs/<id>/material/`、`packs/rubric.md`。

- [x] 预分配六包，每包 1–2 项：工程包 M01 Q01、M02 Q04、M03 Q05/Q06；实验包 M04 Q07/Q10、M05 Q13/Q15、M06 Q14。编号仅协调者使用，对外随机命名。每个包独立，不让实验记录泄露给工程侧。
- [x] 从已授权记录中选完整短文件、完整行或完整结构块。对照源字节记录原件摘要、范围、替换字段、导出件摘要。只替换身份、路径等识别信息；必要时间关系和跨记录关联必须保留。修改过字节的摘录不得标称原件。无法保留判定依据则弃用。
- [x] 单独预留未参与首轮的同类材料，登记来源组与重叠情况。相同内容换名不算新样本。Case-001 回放与微案例若同源，标注相关性，不称独立外部验证。
- [x] 固定 `private/key.csv` 列为 `pack,qid,expected,criterion,visible_basis`。每行给出单一预期、规则及审查者可见的依据；不得依据历史裁决填答案。至少覆盖明确 PASS、FAIL、UNKNOWN；NOT_APPLICABLE 仅用于有范围依据的 G2。真实记录不足就报告缺口，不拼接制造反证。
- [x] 非参评复核者只凭脱敏材料核对每项预期是否唯一可支持。无法确认则换样；九项覆盖或三类标签不全时暂停，向用户说明缺什么。
- [x] 核对 `packs/rubric.md` 与基线判据一致，删去具体案例示例和来源链接。`brief.json` 仅含中性包号、阶段、目标项与允许引用的文件清单。记录分派表，不把答案、来源表或分派表放入包内。
- [x] 在 `$CAL` 运行以下命令，冻结规则、包与答案。私下保存打印的摘要和只读快照，不向审查者发送清单；已有清单时必须新开批次。

```bash
python3 - <<'PY'
from pathlib import Path
import hashlib, json
files = sorted(p for d in ('packs', 'private') for p in Path(d).rglob('*') if p.is_file())
assert files and all(not p.is_symlink() for p in files)
data = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
with open('freeze.json', 'x', encoding='utf-8') as out:
    json.dump(data, out, sort_keys=True, ensure_ascii=False)
print(hashlib.sha256(Path('freeze.json').read_bytes()).hexdigest())
PY
```

**检查点：** 一行 64 位十六进制摘要；未完成冻结不得分派。摘要用于检测变更，不证明来源或访问隔离。

## 3. 独立审查和锁定

**创建：** `responses/<assignment>.json`、`private-results/intake.csv`、`private-results/response-hashes.csv`。

- [x] 先用无关的占位记录检查收件规则：重复 Q、漏项、越界引用、空理由和非 G2 的 NOT_APPLICABLE 均应被拒；一条合法 UNKNOWN 可无引用。占位记录不进入统计。
- [x] 为每包分派三个全新上下文，共 18 份。固定角色、模型、材料与提示；分批提交，不展示其他意见，不根据先到结果临时补提示。每份只返回以下格式，示例中的占位符不是答案：

```json
{"pack":"<id>","items":[{"id":"<Qxx>","status":"<status>","refs":[],"reason":"<可见事实及适用边界>"}]}
```

- [x] 每份按上述字段精确检查，无额外键；目标项各一次。状态限 PASS、FAIL、UNKNOWN、NOT_APPLICABLE。理由去空白后非空且最多 1024 字符；引用最多 16 个，去重且仅来自包内清单，除 UNKNOWN 外至少一个。定向答卷不是完整 DQM 动态记录，不补填未评价项。
- [x] Case-001 另设三个全新审查者，均覆盖九个目标项。各自先提交并锁定四项工程意见，再接收其本人意见摘要和五项实验材料，不允许回改。每路两阶段合为一份，单独统计，不给历史意见或标准答案。
- [x] 保存原始响应、摘要、收件时间、格式检查与缺交记录。格式错误原样保留，不静默重答；传输失败单记并说明替补，不把未交当 UNKNOWN。首轮 18 份与回放 3 份全部锁定前不比较答案。

## 4. 揭盲、计分和验收

**创建：** `private-results/matrix.csv`、`private-results/disagreements.csv`、`private-results/report.md`。不改产品代码；首轮用小表逐行核对，无需新 CLI。

- [x] 复算 `freeze.json` 摘要及所列文件摘要，与冻结副本逐项一致才揭盲。若泄露或变更，保留记录，停用受影响批次。
- [x] 矩阵每行一个 `(包, Q项)`，列为 `pack,qid,expected,r1,r2,r3,unanimous,all_correct,severe_count,cause`。六包共九行、27 个状态，不是 18 个状态。回放另表九行，预期与正确性留空。
- [x] 用以下验算例校对计分：预期 PASS、三人均 UNKNOWN → 原始一致但未达标；预期 UNKNOWN、一人 FAIL → 严重错误 1；预期 FAIL、三人均 PASS → 严重错误 3。不得把一致误判算通过。
- [x] 格式门槛为首轮 18/18 合法，回放另列 3/3。严重错误逐人逐项计数：FAIL→PASS、PASS→FAIL、明确缺证 UNKNOWN→FAIL，任一出现即未通过。UNKNOWN→PASS、明确项→UNKNOWN 和其余偏差分别披露。
- [x] 对预期 PASS/FAIL 的有效行，以三人均符合预期的行数除以全部此类行数，要求至少 90%，不四舍五入；另报纯三路一致率、逐人正确数与分母。零分母不可验收。首轮至多九行，因此该门槛实际要求明确项全部达标，不作总体可靠性推断。
- [x] 回放只报告三路相同的项数/9、分歧和理由，不计正确率、不参与微案例门槛。无效包、缺交或缺覆盖不得通过缩小分母宣告成功。

## 5. 分歧分析、复测与交付

**创建：** `private-results/revisions.md`、`private-results/final.md`；需要复测时另建 `round-2/`，沿用相同目录结构。公开摘要候选路径为 `docs/dqm-calibration-summary.md`，仅经用户批准后写入仓库。

- [x] 对每处分歧逐条标明材料问题、判据问题、执行问题或待查，引用可见事实。预期错误的样本标为无效，保留原始统计并另报有效集；用新样本补位，不覆盖答案，不以多数票定案。
- [x] 写出最小修订建议和受影响指标。涉及角色契约或规则变更先交用户审阅，不直接修改生产规则。需要验证修订时，用冻结的未见样本、全新上下文和相同门槛重复步骤 2–4；无可比样本则标明复测受阻。
- [x] 并列展示原始轮与复测轮的分子、分母、严重错误、无效样本及原因。未复测不得声称一致性改善。结论限本模型环境及该批材料，区分「通过」「未通过」「材料或隔离不足，无法验收」。
- [x] 交付可复用的空白包模板、冻结协议、私有逐项矩阵、分歧与修订记录、脱敏结论。公开稿检查不得含原件、答案映射、身份或绝对路径。运行 `git status --short` 核对无意外改动；不自动提交、合并或推送。
