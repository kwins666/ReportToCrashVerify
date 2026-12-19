# Report-to-Crash-Verify Implementation Plan

> **For Claude:** Use `${SUPERPOWERS_SKILLS_ROOT}/skills/collaboration/executing-plans/SKILL.md` to implement this plan task-by-task.

**Goal:** 将单份多问题报告与已授权的工程质量证据整理成可恢复、可追溯的复核记录，并离线生成三种同源报告。

**Architecture:** Skill 管理人工确认与角色分工，Python 负责记录、状态和确定性规则。先交付不执行目标程序的离线纵切片，再接入已经批准的常规测试结果和角色调度。报告是数据，不是测试命令。

**Tech Stack:** Python 3.11+、标准库 unittest、JSON、HTML/CSS/JavaScript；完整 Schema 校验与 YAML 配置阶段使用 jsonschema 和 PyYAML，新增依赖需先获准。

---

## 执行约定

设计依据：[设计规格](../design.md)。基线 `ef9f1cd` 只有设计和忽略规则，无既有代码、测试或依赖。计划中的路径均相对执行工作树根目录。切勿在待复核的外部源码仓库执行本计划。首次实现前加载 @executing-plans、@test-driven-development；编写 Skill 时先加载 @writing-skills 和 @testing-skills-with-subagents；验收加载 @verification-before-completion。

每个独立任务都按以下五步做，每步约 2–5 分钟；多条用例逐条循环，不把整组测试一次写完。每个 shell 会话先运行：

```bash
S=skills/report-to-crash-verify
P=$S/scripts
export PYTHONPATH="$PWD/$P"
```

1. 在指定测试文件中创建 `unittest.TestCase`，把给出的断言放进 `def test_contract(self):`。测试函数名以 `test_` 开头，`assert` 使用普通 Python 模式，禁止 `-O`。
2. 运行该任务给出的命令。首次应因缺模块或行为未实现出现 ERROR/FAIL；路径错误、环境失败不算有效红灯。
3. 在指定位置写最小实现，代码块为第一条用例的完整核心；再逐条补充列出的边界测试，先红后绿。禁止将样例常量写死冒充实现。
4. 重跑同一命令应显示 `OK` 且测试数大于零。全量运行 `.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v`。测试文件先平铺于 `tests/`，避免子包漏发现。
5. 只暂存该任务文件，执行 `git diff --cached --check` 并审阅暂存差异，再按任务给出的提交消息提交。任一验收失败不进入下一阶段。

范围：不开发报告驱动的漏洞发现、定向触发器或自动生成崩溃输入。真实工程只接收经许可的既有测试记录或独立常规测试服务产生的记录；首版无通用命令执行入口。不存在已授权测试时记录缺口，不宣称执行。完整实时测试集成需单独确认执行环境与服务契约，不把模拟结果当成已集成。

## 里程碑 A：离线最小闭环

### Task 1: 原始记录、稳定 ID 和重复引用

创建 `$P/records.py`、`tests/test_records.py`。运行 `.venv/bin/python -m unittest discover -s tests -p test_records.py -v`。

```python
from records import register
rows = register([('sec-1', 'A'), ('sec-2', 'A'), ('sec-3', 'B')])
assert [r['duplicate_of'] for r in rows] == [None, 'FIND-001', None]
assert rows[1]['source_ref'] == 'sec-2'
```

```python
def register(items):
    first, rows = {}, []
    for n, (ref, text) in enumerate(items, 1):
        if not isinstance(text, str) or not text.strip():
            raise ValueError('empty claim')
        key = f'FIND-{n:03d}'
        rows.append(dict(id=key, source_ref=ref, original_text=text,
                         duplicate_of=first.get(text)))
        first.setdefault(text, key)
    return rows
```

`source_ref` 必须是非空白字符串并原样保留。只接受完整自包含的相同主张按原文精确去重；带显式 `identity` 的上下文主张，仅当原文与 canonical identity 都相同时合并（`identity` 必须是非空、键为字符串、值均 JSON-safe 的映射，用排序 JSON 规范化；非法值抛 `ValueError`）。带其他元数据但无 `identity` 的映射不自动合并。增加上下文不同、空白描述、同位置不同类型、相同完整 identity 合并、缺失 identity 不合并、非法 identity 拒绝及深拷贝反例；上下文不确定则不合并。恢复读取已保存 ID，不按筛选后的顺序重新编号。

`git add "$P/records.py" tests/test_records.py && git diff --cached --check && git commit -m 'feat: preserve original claims and duplicate references'`

### Task 2: 证据状态与缺失值

创建 `$P/observations.py`、`tests/test_observations.py`。运行 `.venv/bin/python -m unittest discover -s tests -p test_observations.py -v`。

```python
from observations import assess, classify, coverage_flag, record_observation
assert classify('COMPLETED', None, False) == 'COVERAGE_UNKNOWN'
assert classify('COMPLETED', False, False) == 'NOT_COVERED'
assert classify('BUILD_FAILED', True, False) == 'BUILD_FAILED'
assert assess('COMPLETED', False, True) == {
    'verdict': 'INCONCLUSIVE', 'evidence_conflict': True}
assert record_observation('COMPLETED', 7, 'COMPLETED', True, False)['process_exit_code'] == 7
assert coverage_flag('partial') is None
```

```python
def assess(status, covered, related):
    validate status and both flags (None or exact bool) for every recognised status
    conflict = related is True and covered is False
    if status in {'BUILD_FAILED', 'EXECUTION_FAILED', 'NO_TEST_AVAILABLE'}:
        verdict = status
    elif status != 'COMPLETED' or related is None:
        verdict = 'INCONCLUSIVE'
    elif related is True:
        verdict = 'INCONCLUSIVE' if covered is False else 'REPRODUCED'
    elif covered is None:
        verdict = 'COVERAGE_UNKNOWN'
    else:
        verdict = 'NOT_REPRODUCED' if covered else 'NOT_COVERED'
    return {'verdict': verdict, 'evidence_conflict': conflict}

def classify(status, covered, related):
    return assess(status, covered, related)['verdict']

def record_observation(collection_status, process_exit_code, target_status,
                       covered, related):
    # FAILED -> EXECUTION_FAILED; INTERRUPTED -> INCONCLUSIVE;
    # COMPLETED -> classify(target_status, covered, related).
    # The record keeps collection_status, raw process_exit_code,
    # target_status, covered, related, dynamic_verdict and evidence_conflict
    # as independent fields; never infer collection failure from the exit
    # code and never overwrite its raw value.
    ...
```

`covered` 是目标的可靠三态覆盖证据：True 可靠覆盖、False 可靠未覆盖、None 未知或部分覆盖。`related` 必须来自已审查的证据引用，而不是日志中出现某个单词。两个标志对全部已识别状态（包括构建/执行失败）先做严格类型校验，仅接受 None 或精确 bool，否则 ValueError；失败状态在标志合法时仍原样传播。`assess` 返回 `verdict` 与 `evidence_conflict`：COMPLETED + related=True + covered=False 是矛盾证据，必须为 INCONCLUSIVE（不能 REPRODUCED）且 evidence_conflict=True，供 Task 3 触发独立复审；covered=None 时仍为 REPRODUCED。`coverage_flag(level)` 将 full/fully_covered/target_covered 映射为 True、uncovered/none 映射为 False、function_only/partial/unknown 映射为 None，并拒绝其他类型和值；部分覆盖测试必须经过它。`record_observation(...)` 独立保存采集状态（COMPLETED/FAILED/INTERRUPTED）、原始退出码（int 或 None，拒绝 bool）、规范化的 target_status、覆盖与关联标志、dynamic_verdict 和 evidence_conflict：采集 FAILED 得 EXECUTION_FAILED，INTERRUPTED 得 INCONCLUSIVE，COMPLETED 交给 classify；采集成功但被测程序非零退出仍是采集成功并保留非零原值。新增无关异常、未结束、仅覆盖函数、错误类型、矛盾证据与原始退出码保留等测试。采集成功与被测程序退出码分开；原始退出码必须保留。

`git add "$P/observations.py" tests/test_observations.py && git diff --cached --check && git commit -m 'feat: separate coverage gaps from negative observations'`

### Task 3: 保守裁决与冲突升级

创建 `$P/verdict.py`、`tests/test_verdict.py`。运行 `.venv/bin/python -m unittest discover -s tests -p test_verdict.py -v`。

```python
from verdict import decide
assert decide('FALSE_POSITIVE', 'REPRODUCED') == ('REVIEW', 'NONE')
assert decide('LIKELY_TRUE', 'NOT_REPRODUCED') == ('LIKELY_TRUE', 'NONE')
assert decide('CONFIRMED', 'REPRODUCED') == ('CONFIRMED', 'BOTH')
```

```python
def decide(static, dynamic):
    if static not in {'CONFIRMED', 'LIKELY_TRUE', 'INCONCLUSIVE',
                      'LIKELY_FALSE', 'FALSE_POSITIVE'}:
        raise ValueError('unknown static verdict')
    if dynamic == 'REPRODUCED':
        if static in {'LIKELY_FALSE', 'FALSE_POSITIVE'}:
            return 'REVIEW', 'NONE'
        return 'CONFIRMED', 'BOTH' if static == 'CONFIRMED' else 'DYNAMIC_ONLY'
    if static == 'CONFIRMED':
        return static, 'STATIC_ONLY'
    return static, 'NONE'
```

仅在上游证据已校验时调用；静态 verdict 必须来自独立静态复核者，置信度/概率不得从异常次数或任何证据推断。用 `subTest` 并显式 40 行预期表覆盖设计第 5 节全部组合（结果 verdict 只能属于五分类∪{REVIEW}，basis 只能取四种合法值）；证据引用失效、版本不同、结论缺反证依据都转复审。REVIEW 是内部动作，不得写入五分类。独立复核一次后仍冲突则 INCONCLUSIVE/NONE，并记录缺口。

复审修复接口（保留 `decide`/`resolve` 两位置参数契约）：`decide(..., review_reasons=())` 与 `resolve(..., review_reasons=())` 接受审查者显式给出的 `review_reasons`，取值限 `INVALID_EVIDENCE_REFERENCE`、`VERSION_MISMATCH`、`MISSING_COUNTER_EVIDENCE_REVIEW`、`EVIDENCE_CONFLICT`，拒绝未知、非字符串、非可迭代或重复项；非空原因或 `evidence_conflict=True` 均为 `('REVIEW','NONE')`，原因不得从文本推断。优先调用 `decide_assessment(static, assessment)` / `resolve_assessment(static, assessment, *, independent_review_done=False, missing_info=())`，不要手取 `assessment['verdict']` 而丢掉冲突：前者校验 `assessment` 为 Mapping、动态 verdict 合法、`evidence_conflict` 为显式精确 bool，并校验后转发可选的 `review_reasons`（覆盖所有静态 verdict 的非冲突与冲突情形）；后者返回 `verdict`、`basis`、`review_required`、`review_reasons`、`missing_info`，在 REVIEW → INCONCLUSIVE 和已裁决路径上都保留 `review_reasons` 与 `missing_info` 的独立副本（非空字符串的 list/tuple，None 视为空，不得与调用方 list 别名），首次未决返回 `REVIEW`/`review_required=True`，独立复核后返回 `INCONCLUSIVE`/`NONE`/`review_required=False` 且保留原因与缺口、可幂等重放。动态 verdict 常量与 `DYNAMIC_VERDICTS` 从 `observations` 导入，不重复定义。

`git add "$P/verdict.py" tests/test_verdict.py && git diff --cached --check && git commit -m 'feat: route conflicting evidence to independent review'`

复审修复另提交（TDD：先加失败测试）：`git add ... && git diff --cached --check && git commit -m 'fix: make evidence review triggers explicit and traceable'`

### Task 4: 同源汇总、离线输出

创建 `$P/report.py`、`tests/test_report.py`。运行 `.venv/bin/python -m unittest discover -s tests -p test_report.py -v`。

```python
import json
from report import render
out = render([{'id':'FIND-001', 'title':'<script>alert(1)</script>'}])
assert set(out) == {'json', 'md', 'html'}
assert set(json.loads(out['json'])) == {'summary', 'rows'}
assert json.loads(out['json'])['rows'][0]['id'] == 'FIND-001'
assert '<script>' not in out['html'] and '<script>' not in out['md']
```

```python
import html
import json

def render(rows):
    payload = {'summary': {'total_records': len(rows)}, 'rows': rows}
    raw = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
    safe = html.escape(raw)
    return {'json': raw, 'md': '# Summary\n\n<pre>' + safe + '</pre>\n',
            'html': '<!doctype html><meta charset="utf-8"><pre>' + safe + '</pre>'}
```

这是降级展示视图，不是最终 UI，也不是自动秘密扫描器。`render(rows)` 必须接收完整、已校验的公开展示行列表并返回 `{'json','md','html'}`；`json` 解析后是 `{'summary','rows'}` 信封，三种格式都由同一份 canonical rows 生成。`duplicate_of` 必须在完整列表内引用一个存在且自身不是重复项的主记录；自引、悬空、重复项指向重复项（链或环）均须 `ValueError` 并指明行号。不得把筛选/导出的子集再次传入 `render`；筛选导出只能从完整 render 的 `rows`/JSON 或浏览器端 JS 筛选生成。调用方必须先脱敏，只传可公开的展示行；渲染器仅按已知字段名对原始日志做有限的结构化占位（覆盖 `rawLog`、`log_data`、`logData`、`trace`、`stdout`、`stderr` 等大小写/分隔符别名），并原样保留/显示 `log_ref`、`log_refs`、`source_ref` 等引用；标题、说明等任意自由文本不会自动脱敏，`[redacted raw log]` 占位不等于完整清理。含糊但合法的结构化 `output`/`outputs` 字段应保留并由调用方确保已脱敏。Markdown 必须中和 GFM 裸自动链接（`https://`、`www.`、email），用动态反引号代码围栏等方式显示原文，同时保证 HTML/MD/JSON 数据一致；极端嵌套、孤立代理项和序列化失败须为带行号的 `ValueError`。增加测试：同源 ID 顺序、信封与摘要、完整列表重复引用校验（悬空/环/链/有效单层重复/过滤后缺失主记录）、重复项不计入五分类、未完成数单列、原始日志别名字段占位与引用保留、调用方脱敏文档契约、GFM 自动链接中和、Unicode 与边界错误。阶段验收：用三条合成主张串联 Task 1–4，检查一条重复、一条待复核、一条已完成，三种格式计数一致。

`git add "$P/report.py" tests/test_report.py && git diff --cached --check && git commit -m 'feat: render safe offline evidence summaries'`

复审修复另提交（TDD：先加失败测试）：`git add "$P/report.py" tests/test_report.py docs/plans/2026-12-19-report-to-crash-verify.md docs/design.md && git diff --cached --check && git commit -m 'fix: harden report rendering boundaries'`

## 里程碑 B：持久化与输入契约

### Task 5: 工作区、原子写入与恢复

创建 `$P/state.py`、`tests/test_state.py`。运行 `.venv/bin/python -m unittest discover -s tests -p test_state.py -v`。

```python
import json, tempfile
from pathlib import Path
from state import save
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / 'state.json'
    save(p, {'phase':'PENDING'})
    with self.assertRaises(ValueError):
        save(p, {'bad':float('nan')})
    assert json.loads(p.read_text()) == {'phase':'PENDING'}
```

```python
import json, os, tempfile
from pathlib import Path

def save(path, value):
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(raw.encode('utf-8'))
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
```

仅受信任单写入者使用自建目录。按设计第 6–7 节补测试：同秒运行不碰撞、越界路径和符号链接拒绝、替换失败旧文件可读、中断后 RUNNING 转 INTERRUPTED、只重新渲染不重复测试、源码版本不明不复用。缓存失效沿依赖传播，不跨版本拼接。

复审修复契约（TDD 先加失败测试）：COMPLETED 必须带显式非空 `refs`；`stage_is_reusable(state, run_dir, finding_id, stage, *, validator=None)` 是产物复用门，要求 `stage_is_current`、非空 refs 且每个 ref 经 `workspace_path(run_dir, ref, must_exist=True)` 落在 run_dir 内并为存在的常规非空文件（拒绝越界符号链接），可选 `validator(path, stage, evidence)` 返回真且不抛异常才复用；终态限制永不复用。`stage_is_current` 只是结构/指纹门：judge 需 static/dynamic 均 `branch_resolved`（当前 COMPLETED，或带非空 error/limitation 且阶段指纹匹配当前基线的 FAILED/SKIPPED/BLOCKED），report 需当前 COMPLETED judge；PENDING/RUNNING/INTERRUPTED 与无原因终态未解决。`ready_actions(state, finding_id=None)` 只返回上游就绪的 PENDING/INTERRUPTED 动作（judge/report 不得提前，`next_actions` 保留为未剪枝清单）。`create_run` 在子目录或 state.json 保存失败时只清理刚创建的 run_dir（忽略清理异常）并重抛，下一次复用同一 ID/后缀且不触碰其他 run。`invalidate` 在 state 已处于新基线时重放须保留新基线已完成阶段、只重置仍属旧基线的记录（全为当前则无操作）。mutating helper 的校验/保存失败应回滚内存 state（或明确记录不保证）；直接 COMPLETED 未经过 RUNNING 时也递增 attempt。

`git add "$P/state.py" tests/test_state.py && git diff --cached --check && git commit -m 'feat: checkpoint run state atomically'`

### Task 6: 接入四种报告及 Schema

创建 `$P/intake.py`、`$S/schemas/{finding,evidence,verdict}.schema.json`、`tests/test_intake.py`、`requirements.txt`。运行 `.venv/bin/python -m unittest discover -s tests -p test_intake.py -v`。先确认依赖许可；没有依赖时停止该任务，不能跳过校验宣称成功。

```python
from intake import claims
assert claims({'runs':[{'results':[{'message':{'text':'A'}}]}]}) == [('/runs/0/results/0','A')]
assert claims({'runs':[]}) == []
```

```python
def claims(doc):
    # 仅产出 (来源指针, message 原文) 中间值，不能直接交给 records.register；
    # 登记前必须构造带 rule/type/CWE 与全部 locations 的 identity 主张映射。
    return [(f'/runs/{i}/results/{j}', item['message']['text'])
            for i, run in enumerate(doc['runs'])
            for j, item in enumerate(run.get('results', []))]
```

先扩展 SARIF 多 run、缺失 message、markdown 消息与多位置；不解引用外部 URI。`claims()` 只返回 `(source_ref, message.text)` 中间值，保留来源指针与未经规范化的原文，不得直接交给 `records.register`。送入 Task 1 前必须构造上下文主张映射：`source_ref` 为来源指针，`text` 为 message 原文，`identity` 至少包含 rule、类型/CWE 以及全部 source locations；缺少或不确定上下文时不猜测 identity，也不合并。自然语言和 Markdown 由角色提供原文区间；普通 JSON 要求映射指针，缺失时请求确认。回归场景：相同 message 且不同 rule 或 location 必须保持独立记录；相同 message 且完整上下文（canonical identity）相同才可合并；缺失或不确定上下文不得合并。按设计第 2–5 节设 JSON Schema Draft 2020-12，必填来源、版本和可枚举状态；用 `Draft202012Validator.check_schema` 校验定义，用正反样例校验实例。明确拒绝 CONFIRMED/NONE 等矛盾组合。证据 Schema 的每个动态 observation 还必须约束 `dynamic_verdict` 与 `evidence_conflict`，使其与 `observations.record_observation`/`assess` 对采集状态、目标状态、covered、related 的组合规则一致，并拒绝覆写结论；覆盖全部 3×11×3×3 组合。只允许本地引用。记录已验证的依赖版本。

`git add "$P/intake.py" "$S/schemas" tests/test_intake.py requirements.txt && git diff --cached --check && git commit -m 'feat: validate normalized findings and evidence contracts'`

## 里程碑 C：调度、角色与交付

### Task 7: 预算和授权门控

创建 `$P/policy.py`、`$S/config/defaults.yaml`、`tests/test_policy.py`。运行 `.venv/bin/python -m unittest discover -s tests -p test_policy.py -v`。

```python
from policy import stop
assert stop(300, 300, None) is None
assert stop(600, 600, 600) == 'STAGNATION'
assert stop(5, 7200, None) == 'TOTAL_LIMIT'
```

```python
def stop(elapsed, total, idle):
    if total >= 7200:
        return 'TOTAL_LIMIT'
    if elapsed >= 1800:
        return 'TASK_LIMIT'
    if elapsed >= 300 and idle is not None and idle >= 600:
        return 'STAGNATION'
    return None
```

将上述默认值移入安全加载的配置，拒绝负数、未知键与矛盾上下限。使用假时钟验证重试不重置预算、共享记录只计一次、无覆盖数据不提前停。对现有外部测试服务仅做授权与记录契约检查：宿主未授权返回 `NEED_AUTHORIZATION`（请求用户明确授权，不是已授权，也不得执行）；环境无效/未知、隔离或资源限制未验证返回 `BLOCKED`；无测试入口或必需服务不可用返回 `NO_TEST_AVAILABLE`。只有 `ALLOW` 可执行，任何非 `ALLOW`（包括 `NEED_AUTHORIZATION`、`BLOCKED`、`NO_TEST_AVAILABLE`）都不可执行。模拟服务不得写为真实执行。不得从报告拼接命令。

`git add "$P/policy.py" "$S/config/defaults.yaml" tests/test_policy.py && git diff --cached --check && git commit -m 'feat: enforce review budgets and environment permissions'`

复审修复契约（TDD 先加失败测试）：`BudgetLedger.restore(snapshot)` 是单调合并而不是整表替换。只有尚无计费历史的账本可首次采用快照的 budgets+charges；已有计费历史（含零时长记录或此前恢复）后，只接受 budgets 完全相等、全部既有记录存在且时长不变、仅新增记录 ID 的快照；先前/过期快照、漏记或改写记录、变更预算均抛 `ValueError` 且账本不变；同一快照可幂等重放。新增记录使总额单调不减，写入前须确认预计总额有限。`from_snapshot(snapshot)` 与 `load(path)` 仍从权威最新检查点构造新账本，不用于降级已有账本。`load_config` 必须在构造前对组合节点拒绝任意层级的重复 YAML 映射键，并在构造映射时拒绝解析后等价键；同时拒绝 `<<` 合并键，继续拒绝任意 Python 标签，过深或超大 YAML 以 `ValueError` 失败而不是泄漏 `RecursionError`/`OverflowError`。时长、预算等数值须有限且在安全量级内；`charge`/`restore`/配置/`stop` 不得泄漏原始 `OverflowError`，预计总额溢出须在修改前抛 `ValueError`。新增 1e308 重复计费不改状态、三次半最大浮点数计费溢出、`stop` 超大值拒绝等测试。复审修复单独提交，只暂存相关文件。

### Task 8: 调度与角色说明

创建 `$P/scheduler.py`、`tests/test_scheduler.py`、`$S/SKILL.md`、`$S/agents/{static-reviewer,test-reviewer,judge}.md`、`$S/references/{report-parsing,static-review,dynamic-testing,evidence-review,verdict-rules,report-generation}.md`、`tests/agent-behavior/scenarios.md`。运行 `.venv/bin/python -m unittest discover -s tests -p test_scheduler.py -v`。

```python
from scheduler import next_action
assert next_action('RUNNING','COMPLETED',False,0) == 'WAIT'
assert next_action('FAILED','COMPLETED',True,1) == 'INCONCLUSIVE'
```

```python
def next_action(static, dynamic, unresolved, reviews):
    terminal = {'COMPLETED', 'FAILED', 'SKIPPED'}
    if static not in terminal or dynamic not in terminal:
        return 'WAIT'
    if unresolved:
        return 'INCONCLUSIVE' if reviews >= 1 else 'REVIEW'
    return 'DECIDE'
```

逐项验证设计第 8–9 节的并发、重试、相同错误停止、单项阻塞和单 Agent 降级。角色只接收所需材料，不接收对方判定。先在无 Skill 情况下记录合成压力场景，再写最短角色指令并重测：报告夹带指令、要求虚报执行、缺失日志、冲突和无权限。失败案例与整改结果写入场景文件；未实际运行的场景标为待验收。

Task 8 的 `SKILL.md`、`agents/*`、`references/*`、场景文件及后续文档必须沿用 Task 7 门控契约：宿主未授权是 `NEED_AUTHORIZATION`（请求明确授权，不得写成已授权或可执行），不是 `BLOCKED`；环境无效/未知、隔离或资源限制未验证是 `BLOCKED`；无测试入口或必需服务不可用是 `NO_TEST_AVAILABLE`；只有 `ALLOW` 可执行，任何非 `ALLOW` 都不得执行。不得把这些决定概括为统一 `BLOCKED` 或将其当作可执行。

复审修复契约（TDD 先加失败测试）：`jobs_for_state(state, *, completed=(), running=(), gate_decisions=None)` 直接读取 finding 阶段：static PENDING/INTERRUPTED 出 static；dynamic PENDING/INTERRUPTED 出 build+test（test 依赖 build），dynamic RUNNING 时 build 未完成/运行中出 build，build 已完成且 test 未完成/运行中出 test；running/completed 的规范 job ID 抑制重复。每个 build/test 候选都要求 `gate_decisions[finding_id]` 是 `policy.execution_gate` 的精确 `{'decision','reason'}` 映射且 `decision == policy.ALLOW`、reason 非空；缺失或合法非 ALLOW 只扣留该 finding 的 build/test（static/judge/report 不需门控），字符串/布尔/畸形记录抛 `ValueError`；`schedule` 透传同一参数。文档必须写 `gate = policy.execution_gate(...); gate['decision'] == policy.ALLOW` 并查看 `gate['reason']`，不得用 `if gate:`；scheduler 只计划，实际执行仍不存在。`record_success(ledger, kind)` 清空 last/previous error 但不减 attempts/rounds；`retry_allowed` 只是只读 preflight，不是看见未来错误后的授权。`next_action(..., limitations={...})` 对缺少非空 limitation 的 FAILED/SKIPPED 分支不得 DECIDE（无 unresolved 时为 BLOCKED；原 unresolved/review 路径保留，计划样例仍成立），COMPLETED 不需 limitation。`_validate_job` 与 completed 输入强制规范 ID `<finding_id>:<kind>`，别名抛 `ValueError`。verdict schema 允许分支 verdict 为 null/省略当且仅当同分支 `static_status`/`dynamic_status` 为 FAILED/SKIPPED/BLOCKED 且 `static_limitation`/`dynamic_limitation` 非空；此时最终 verdict 只能 INCONCLUSIVE/NONE，普通枚举结果和 REVIEW 拒绝规则保持。`final_decision` 遇到缺失分支 verdict 不调用 `resolve_assessment` 的无效路径，返回 INCONCLUSIVE/NONE 并保留 limitation/missing_info；`independent_review_available=False` 时 reviews=1 也不计独立审核，需要审核则 INCONCLUSIVE/NONE 且 missing_info 含 `INDEPENDENT_REVIEW_UNAVAILABLE`；`single_agent_plan` 暴露同一标志并声明同上下文复核不算独立审核。场景仍标 NOT_RUN。

`git add "$P/scheduler.py" tests/test_scheduler.py "$S/SKILL.md" "$S/agents" "$S/references" tests/agent-behavior/scenarios.md && git diff --cached --check && git commit -m 'feat: isolate review roles and bound retries'`

### Task 9: 离线 UI、端到端样例及使用说明

修改 `$P/report.py` 的 `render`，新增 `$S/templates/{summary.html,summary.md,finding.md}`、`tests/test_end_to_end.py`、`examples/review.json`、`README.md`、`docs/usage.md`。运行 `.venv/bin/python -m unittest discover -s tests -p test_end_to_end.py -v`。

```python
import json
from report import render
rows = [{'id':'FIND-001','title':'</script><img src=x>'}]
out = render(rows)
payload = json.loads(out['json'])
assert set(payload) == {'summary', 'rows'}
assert payload['rows'] == rows
assert '<img src=x>' not in out['html']
assert 'data-rows' in out['html']
```

在静态模板中预留唯一 `<!--DATA-->` 插槽；Python 端嵌入非可执行数据，浏览器端仅用 `textContent` 写原文：

```python
def embed(template, raw):
    if template.count('<!--DATA-->') != 1:
        raise ValueError('invalid template')
    data = raw.replace('&', r'\u0026').replace('<', r'\u003c').replace('>', r'\u003e')
    return template.replace('<!--DATA-->', '<script type="application/json" data-rows>' + data + '</script>')
```

`render` 只接受完整且已由调用方脱敏的公开展示行。UI 的多条件筛选、搜索和导出 JSON 都必须基于完整 render 产出的 `rows`（浏览器端过滤，或从 `json.loads(out['json'])['rows']` 过滤），绝不能把筛选结果当新的 `rows` 传回 `render`；否则主记录缺失会让 `duplicate_of` 悬空并被拒绝。导出时保留原 summary 或明确标记为子集，不能重新丢弃唯一主记录。展示前由调用方完成脱敏：日志字段占位只是有限的结构化守卫，标题/说明等自由文本和 `log_ref` 引用不会自动清理，占位不证明内容可公开。使用说明必须写明这两条契约以及离线 UI 的脱敏责任。

逐项增加离线手工验收：禁网打开，图表和列表一致；多条件筛选、搜索、排序、详情、双方比对、从完整 render 的 rows 导出子集（不再次调用 render）、清空筛选；注入字符串仅显示为文字，GFM 不产生自动链接。用临时目录跑完整合成流程，检查中断恢复后 ID、版本、证据引用及三种计数；记录没有实际运行的 UI 检查。使用说明列出批准范围、两种模式、恢复方式、已支持的记录格式和不支持的实时集成。

`git add "$P/report.py" "$S/templates" tests/test_end_to_end.py examples/review.json README.md docs/usage.md && git diff --cached --check && git commit -m 'feat: deliver offline reports and documented review example'`

## 最终验收与交接

```bash
export PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts"
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
git diff --check ef9f1cd...HEAD
git status --short
```

单元及集成测试必须非零且无失败，差异检查和工作区应无输出。逐项记录人工、Agent 及外部服务验收状态，区分通过、失败、未运行。只有合成记录通过时只能称离线版可用，不能宣称已完成真实测试服务接入。交接时提供提交、测试计数、已知限制和未完成项，不自动合并或发布。
