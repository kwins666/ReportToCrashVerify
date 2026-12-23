# v0.4 Verification Quality Implementation Plan

> **For Claude:** Use `${SUPERPOWERS_SKILLS_ROOT}/skills/collaboration/executing-plans/SKILL.md` to implement this plan task-by-task.

**Goal:** 在显式选择 DQM v1 的新运行中，先验证已有测试材料的质量与适用范围，再决定是否允许动态证据参与现有裁决。

**Architecture:** 先冻结无害对照样本，再用独立工程审查与确定性门禁计算资格。沿用现有证据扩展、内容寻址归档、一次独立复核和报告投影；写入与校验共用一条决策路径，不更改旧运行。

**Tech Stack:** Python、unittest、jsonschema、现有 rtc CLI、JSON Schema 和 Markdown 角色说明；无新增依赖。

---

## 开工约束

阅读[设计](../design-v0.4.md)、[基线](../benchmark-v0.4-baseline.md)。工作树基线 `6216e86`；以下路径相对工作树根。`$S` 精确指向脚本目录，`$K` 指向 Skill 根。每个新 shell 先执行：

```bash
export K=skills/report-to-crash-verify
export S="$K/scripts"
export PY="$(realpath ../v0.3-docker-validation)/.venv/bin/python"
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/tests:$PWD/$S"
"$PY" -c 'import jsonschema, yaml'
```

若无同级虚拟环境，用包含根目录 `requirements.txt` 固定版本的隔离解释器替代 `PY`，不调用系统安装的旧 rtc。`tests` 在路径中是为了 `cli_support`。每项用 @test-driven-development；先看预期的断言失败，导入失败、缺依赖不能算行为红灯。每个编号独立执行；提交前 `git diff --check`，仅暂存该项文件。示例测试均置于 `unittest.TestCase`，使用真实临时工作区，禁止读取本机案例目录或运行目标。

### Task 1: B — 冻结最小对照，并锁定旧行为

**Files:** Create `tests/test_quality_baseline.py`; read `tests/test_cli_pilot.py`, `tests/test_cli_review.py`, `tests/test_observations.py`.

1. 在新测试中以 `tests/test_cli_review.py` 的正常临时运行辅助方法创建两个无害资料组合：X 有构建、正常对照和异常记录，缺工程意见；Y 有修复版本声明与明确动态限制，无日志。预期值只在测试侧，不向审查者提供。不要复制真实历史结论作新规则的答案。
2. 先写 `test_checklist_is_not_an_observation`：将只有可用性清单且无 `log_refs` 的记录误标动态，断言 `BAD_ARGUMENTS`，换成 `limitation` 后应可归档。运行 `"$PY" -m unittest tests.test_quality_baseline -v`；已有约束应绿，失败先调查，不改旧预期。
3. 为旧运行保存裁决、报告的原始字节，重复 `validate` 后逐字节比较。再运行 `"$PY" -m unittest tests.test_quality_baseline tests.test_cli_pilot -q`；原 Pilot 裁决 8、流程 4 不变。X/Y 的新门禁断言放 Task 6。
4. `git add tests/test_quality_baseline.py && git commit -m 'test: pin evidence quality controls and legacy behavior'`。

### Task 2: A — 确定性质量函数

**Files:** Create `$S/driver_quality.py`, `tests/test_driver_quality.py`.

1. 先建同名占位函数 `evaluate(items, *, conflict=False)` 抛 `NotImplementedError`。写表测，改用 `self.subTest` 逐项替换 15 个编号，覆盖四种状态。最小样例：

```python
def test_priority(self):
    items = {f'Q{i:02}': 'PASS' for i in range(1, 16)}
    self.assertEqual(evaluate(items), ('QUALIFIED', 'ELIGIBLE'))
    items['Q02'] = 'UNKNOWN'
    self.assertEqual(evaluate(items), ('INSUFFICIENT_EVIDENCE', 'REVIEW_REQUIRED'))
    items['Q12'] = 'FAIL'
    self.assertEqual(evaluate(items, conflict=True)[1], 'EXCLUDED')
```

2. `"$PY" -m unittest tests.test_driver_quality -v` → 预期未实现。将下列纯函数放入新模块，输入只能是 Task 3 校验完的状态映射。原因码另从原始分组按编号排序收集，不在首个失败处丢失其他项。

```python
ALL = {f'Q{i:02}' for i in range(1, 16)}
G0 = {'Q01', 'Q02', 'Q03', 'Q04', 'Q06'}
G1 = {'Q07', 'Q11', 'Q12', 'Q13', 'Q14', 'Q15'}
G2 = ALL - G0 - G1
VALID = {'PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE'}

def evaluate(items, *, conflict=False):
    if set(items) != ALL or not set(items.values()) <= VALID:
        raise ValueError('invalid quality items')
    eng, trust, extra = ({items[k] for k in g} for g in (G0, G1, G2))
    if 'FAIL' in eng:
        return 'UNQUALIFIED', 'EXCLUDED'
    if eng != {'PASS'}:
        profile = 'INSUFFICIENT_EVIDENCE'
    elif extra & {'FAIL', 'UNKNOWN'}:
        profile = 'LIMITED'
    else:
        profile = 'QUALIFIED'
    if 'FAIL' in trust:
        return profile, 'EXCLUDED'
    if conflict or trust != {'PASS'} or profile != 'QUALIFIED':
        return profile, 'REVIEW_REQUIRED'
    return profile, 'ELIGIBLE'
```

3. 补交叉表：G0 FAIL + G1 UNKNOWN；G2 有依据的不适用；G2 UNKNOWN；全通过但有冲突；缺项与未知枚举。同命令应绿。`git add "$S/driver_quality.py" tests/test_driver_quality.py && git commit -m 'feat: evaluate driver quality separately from evidence eligibility'`。

### Task 3: A — 冻结工程意见与归档绑定

**Files:** Modify `$K/schemas/evidence.schema.json`, `$S/driver_quality.py`, `$S/cli_review.py`（`_validate_dynamic_observation`、`archive_evidence`、`_inspect_archive`）；create `tests/test_quality_contract.py`.

1. 先写 `test_swap_engineering_blob_rejected` 和 `test_observation_cannot_replace_q01`。使用以下契约构造正常样本后各变一处；`"$PY" -m unittest tests.test_quality_contract -v` → 未识别扩展时错误接受。
2. 在顶层 `extensions` 只保留一个新专用键 `driver_quality_v1` 的严格子模式，其他既有扩展仍可用；禁止在非 dynamic 分支、嵌套 observations 或别名位置放置该键。子对象拒绝额外字段。定义：

```text
item = {id: Q01..Q15, status: VALID, refs: [ref], reason: nonempty bounded text}
engineering_ref -> {finding_id, version, driver_sha256, items: [Q01..Q06]}
driver_quality_v1 = {driver_ref, engineering_ref, engineering_sha256,
                     dynamic_record_id, observations: [Q07..Q15],
                     scope: {role: IN_SCOPE|FIXED|UNKNOWN|CONFLICT, refs: [ref]}}
```

3. 从当前归档流程取得已安全读取的同一批字节，不按模型给出的路径二次打开。严格 JSON 解码，拒绝重复字段。对两组分别执行 `len(ids) == len(expected) and set(ids) == expected`，再合并。校验 `dynamic_record_id == record['id']`，finding/version 一致，工程与 Driver 的 SHA-256 各自对应原件。所有引用均为本记录 refs 的子集；PASS、FAIL、不适用和版本角色声明要求非空材料依据。UNKNOWN 保留缺口原因。对输入错误返回既有 BAD_ARGUMENTS，对已归档的不符报告完整性错误。
4. 正常、替换 Driver、错版本、跨记录、重复项、空理由、无依据不适用、伪造总评、归档后篡改分别测试。`"$PY" -m unittest tests.test_quality_contract tests.test_cli_review -q` → 全绿。`git add "$K/schemas/evidence.schema.json" "$S/driver_quality.py" "$S/cli_review.py" tests/test_quality_contract.py && git commit -m 'feat: bind frozen quality evidence to archived inputs'`。

### Task 4: A — 独立审查角色

**Files:** Create `$K/agents/driver-reviewer.md`; modify `$K/agents/test-reviewer.md`, `$K/agents/judge.md`, `$K/SKILL.md`; create `tests/test_quality_roles.py`.

1. 在测试中检查角色入口可达、两组示例能通过 Task 3、工程组不能读取实验意见或填入 Q07。`"$PY" -m unittest tests.test_quality_roles -v` → 缺角色或示例。
2. 给角色写输入白名单和一套与 Task 3 同构的普通单元测试示例：第一阶段只给工程材料和公开文档，冻结 `engineering_ref` 的原件摘要后，第二阶段才给观测。要求不执行、不改源、不写裁决；无法证明记 UNKNOWN。Judge 接收已验证投影，角色仅回传建议。角色隔离记录是协调者声明，不等于操作系统隔离。
3. 同命令应绿。另用一份含旧答案的测试包确认协调者剔除答案；没有真实角色运行则 L3 记 NOT_RUN。`git add "$K/agents/driver-reviewer.md" "$K/agents/test-reviewer.md" "$K/agents/judge.md" "$K/SKILL.md" tests/test_quality_roles.py && git commit -m 'docs: separate engineering and observation review inputs'`。

### Task 5: C — 新运行显式选择策略

**Files:** Modify `$S/rtc.py`, `$S/run_store.py`（`_validate_metadata`、`_metadata_for`、`initialize_run`）、`$S/cli_reports.py`, `$S/cli_review.py`; create `tests/test_quality_policy.py`.

1. `test_policy_round_trip` 在临时项目调用 `init --quality-policy dqm-v1`，断言 `status` 与重新加载元数据一致。`"$PY" -m unittest tests.test_quality_policy -v` → 参数尚不支持。
2. 只给 init 增加 `choices=('dqm-v1',), default=None`；初始化时仅显式选择才在 `versions` 添加 `quality_policy`。沿用原版本键集合，额外只接受该精确组合和值；同步运行清单与交叉校验。其他命令从运行读取，不能传参覆盖。旧运行拒绝新的保留键；无质量包的试点不得回退旧路径。保留旧记录原字节。
3. 加负例：未知策略、只改一份版本、非 init 改策略、旧运行提交新扩展。`"$PY" -m unittest tests.test_quality_policy tests.test_quality_baseline -q` → 全绿。`git add "$S/rtc.py" "$S/run_store.py" "$S/cli_reports.py" "$S/cli_review.py" tests/test_quality_policy.py && git commit -m 'feat: pin trial quality policy at run initialization'`。

### Task 6: C — 在唯一裁决入口做资格判断

**Files:** Modify `$S/cli_review.py:2257-2304`, `$S/cli_reports.py:1126-1165`, `$S/driver_quality.py`; create `tests/test_quality_decision.py`; read `$S/scheduler.py:475-554`.

1. 先从两处提取共享 `decide_archived_inputs(inputs, policy)`，传入已校验的引用与版本；不改变旧逻辑。`"$PY" -m unittest tests.test_cli_review tests.test_scheduler -q` → 旧行为不变。新增 X/Y 对照：X 缺工程材料不能仅凭异常自动确认；Y 保留限制记录、`dynamic_verdict` 为空。`"$PY" -m unittest tests.test_quality_decision -v` → X 预期失败。
2. 对试点按以下顺序处理；保留原意见与限制，资格只是投影，不能修改已归档原件。原始材料缺分支仍 PENDING。版本角色非 IN_SCOPE、范围不唯一或程序与角色冲突必须加复核原因；硬排除优先。清单不能替代有效观测，不接受由退出码推导的覆盖或归因。

```text
legacy                           -> 旧 final_decision，文档字节不变
limitation                       -> 原不可用逻辑 + UNAVAILABLE
quality missing                  -> REVIEW_REQUIRED，禁止旧矩阵兜底
EXCLUDED                         -> 屏蔽动态输入，传不可用原因；保留冲突记录
REVIEW_REQUIRED 且未复核可复核    -> 不写终态，沿用 _pending_result 和撤回逻辑
复核仍缺材料或无独立复核条件       -> INCONCLUSIVE / NONE + missing_info
ELIGIBLE                         -> 原矩阵，仍检查冲突，不自动确认
```

3. 对 `EXCLUDED` 的派生输入使用 `assessment['verdict']=None`、`statuses['dynamic']='BLOCKED'` 和明确 limitation；与原有未决冲突并存时保留复核要求。不可用分支不提升静态结论。写入和重算都从同一映射生成 `extensions` 的策略、画像、资格、稳定原因码、绑定摘要。历史绑定仍由既有流程生成。
4. 测试一次复核上限、相同上下文不算独立、换材料撤回旧结果、重复只读校验、篡改投影被拒。`"$PY" -m unittest tests.test_quality_decision tests.test_cli_review tests.test_scheduler tests.test_verdict -q` → 全绿。`git add "$S/cli_review.py" "$S/cli_reports.py" "$S/driver_quality.py" tests/test_quality_decision.py && git commit -m 'feat: use one eligibility decision for verdict and validation'`。

### Task 7: 有界报告与发布检查

**Files:** Modify `$S/cli_reports.py` (`PUBLIC_ROW_FIELDS`, `_project_row`), `$S/report.py`, `$S/report_zh.py`, `docs/usage.md`; create `tests/test_quality_reports.py`.

1. `test_projection_omits_raw_material` 注入路径、自由文本和身份哨兵，断言三种格式与中文输出只显示策略、画像、资格和稳定原因码，旧行不出现质量字段。`"$PY" -m unittest tests.test_quality_reports -v` → 新摘要缺失。
2. 仅从已复算的可信裁决投影；缺最终裁决展示待办，不反推结论。字段逐个白名单，既有无质量分支保持字节不变。使用说明区分资格、最终结论、报告过期与归档损坏。`"$PY" -m unittest tests.test_quality_reports tests.test_report tests.test_zreport_zh -q` → 全绿。
3. `"$PY" -m unittest discover -s tests -p 'test_*.py' -q`；`git diff --check`。与 `6216e86` 历史基线 1384 项、1 跳过比较，记录新增数和每项跳过原因。无新增失败、未知误通过、硬失败误采信或历史字节变化。
4. `git add "$S/cli_reports.py" "$S/report.py" "$S/report_zh.py" docs/usage.md tests/test_quality_reports.py && git commit -m 'feat: publish bounded quality summaries without changing legacy reports'`。
5. @requesting-code-review 检查策略降级、证据换绑、两条重算路径及历史兼容。按[基线](../benchmark-v0.4-baseline.md)分别记录 L1/L2/L3 的范围、分母、失败和 NOT_RUN。L2 未另获授权不执行，L3 未独立完成不宣称通过。不要自动迁移、合并、推送或打标签。
