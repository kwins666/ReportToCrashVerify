# 崩溃归属审查记录与报告 Implementation Plan

> **For Claude:** Use `${SUPERPOWERS_SKILLS_ROOT}/skills/collaboration/executing-plans/SKILL.md` to implement this plan task-by-task.

**Goal:** 独立保存盲审、对照和人工裁定，自动汇总争议，向读者区分崩溃事实、责任归属和审查状态。

**Architecture:** 审查员在隔离上下文中提交独立意见；记录层只接收既有材料与意见，按条目和版本追加保存。纯函数从当前有效记录计算状态，报告层只消费经过校验的公开字段，不从栈顶推断责任，也不回写原始判决。

**Tech Stack:** Python 3、argparse、JSON Schema、unittest、现有工作区锁及报告事务、静态 HTML/JavaScript、Markdown。

---

## 范围、基线和约束

基线 `feature/v0.3-docker-validation@bd61aa3`。仅在该隔离工作树执行。以下路径以工作树根为准。先读 `skills/report-to-crash-verify/references/report-generation.md`。执行使用 @test-driven-development；收尾使用 @verification-before-completion。测试只用合成记录，不操作真实 bench。

本计划实现独立审查角色的输入隔离、记录与发布契约，不提供自动漏洞发现、触发用例生成或漏洞定位算法。责任意见和符号化位置都是外部已提供的材料；不把未执行的复核说成已完成，也不将意见一致解释为证明。无需额外签署，不增加交互式暂停。

```bash
S=skills/report-to-crash-verify/scripts
P=.venv/bin/python
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/$S"
t() { "$P" -m unittest discover -s tests -p "$1" -v; }
```

每个任务按红灯 → 最小改动 → 绿灯 → 提交执行；先确认失败来自目标断言或缺少新接口而非环境错误。每一步可单独检查。新增模块仅使用标准库和已有依赖。

### Task 1: 定义独立意见及状态转换

**Files:** 新建 `skills/report-to-crash-verify/scripts/attribution.py`、`skills/report-to-crash-verify/schemas/attribution.schema.json`、`tests/test_attribution.py`。

1. 添加 `unittest.TestCase`，导入 `from attribution import compare`：

```python
def test_comparison(self):
    for a, b, expected in [
        ('TARGET', None, 'PENDING'),
        ('TARGET', 'TARGET', 'AGREED'),
        ('UNDETERMINED', 'UNDETERMINED', 'UNDETERMINED'),
        ('TARGET', 'UNDETERMINED', 'ATTRIBUTION_CONFLICT'),
        ('TARGET', 'HARNESS', 'ATTRIBUTION_CONFLICT'),
    ]:
        self.assertEqual(compare(a, b), expected)
        self.assertEqual(compare(b, a), expected)
```

2. 运行 `t test_attribution.py`，预期缺少模块。
3. 实现纯函数；意见枚举与记录状态不可混用：

```python
OWNERS = frozenset('TARGET HARNESS DEPENDENCY SANITIZER ENVIRONMENT MIXED UNDETERMINED'.split())

def compare(a, b):
    for value in (a, b):
        if value is not None and value not in OWNERS:
            raise ValueError('unknown attribution')
    if a is None or b is None:
        return 'PENDING'
    if a != b:
        return 'ATTRIBUTION_CONFLICT'
    return 'UNDETERMINED' if a == 'UNDETERMINED' else 'AGREED'
```

4. 新 schema 用 `oneOf` 区分 `EXECUTOR / BLIND / COMPARISON / ADJUDICATION`，各分支禁止未知字段。公共必填 `version=1, id, run_id, finding_id, kind, created_at, actor, dependencies`；依赖为唯一的 `{id, sha256}` 列表。意见含 `owner, confidence, private_reason, public_basis`，置信度只允许 `LOW/MEDIUM/HIGH`，公开摘要可缺省。对照含两份意见的 ID 和摘要、结构化分歧及可选 `public_difference`，状态由程序计算。人工裁定另见 Task 3。补未知枚举、空依赖、重复 ID、伪造状态、未知字段负例；不能默认为 TARGET。
5. `t test_attribution.py` 全绿。`git add "$S/attribution.py" "$S/../schemas/attribution.schema.json" tests/test_attribution.py && git commit -m 'feat: separate attribution opinions from review state'`。

### Task 2: 隔离盲审输入，冻结后才允许对照

**Files:** 新建 `skills/report-to-crash-verify/agents/crash-attribution-reviewer.md`、`skills/report-to-crash-verify/scripts/attribution_store.py`、`tests/test_attribution_store.py`；修改 `skills/report-to-crash-verify/scripts/attribution.py`。

1. 添加测试：两份输入仅执行者意见、历史判决、标题或内部备注不同，公开给盲审员的字节完全相同。用 `PRIVATE_SENTINEL` 覆盖嵌套字段、文件名及自由文本；整份记录、工作区路径、历史意见不得透传。补提前对照、同一角色自审、冻结后改写测试。
2. `t test_attribution_store.py` 预期缺少存储接口。
3. 角色说明限定只接收经过筛选的客观材料包，无原会话、工作区或历史报告读取权限。由独立上下文提交意见，不让执行者代填。使用新的匿名条目编号、已批准的只读材料副本和摘要；映射表留在记录层。禁止将任意原始对象 `deepcopy` 后仅删除几个键。若宿主不支持上下文隔离或材料本身泄露结论，记 `PENDING`，不宣称完成盲审。仅提示词不等于隔离。
4. 在 `runs/<run>/attribution/<finding>/<record-id>.json` 写独立记录。按现有 ID 规则校验各段、拒绝符号链接与跨运行引用。持 `run_store.workspace_lock`，校验依赖后在同目录写临时文件，完整落盘后以不覆盖的原子发布操作提交。重复 ID 同内容返回已有记录，不同内容拒绝。对照只能引用已经落盘且摘要匹配的 BLIND 与 EXECUTOR；追加新 COMPARISON，不修改任何意见。测试模拟发布中断、重试和两人并发提交。摘要校验不等于防御有权替换整个工作区的人。

   当前材料范围是一个只读派生快照，不是新写文件：取同一 finding 的全部 `evidence/<id>/record.json` 与 `manifest.json`、`findings/<finding>/finding.json`、当前 `verdict.json`（存在时）；排除 state、报告、历史 verdict、日志和无关 finding。按相对引用排序，摘要直接对精确文件字节计算。独立意见的 `dependencies` 必须精确等于该材料 map；不能由提交者自行选择子集。这样新增、替换或撤回相关归档都会改变当前 map；无关 finding 和报告重生成不改变它。缺失被快照引用的文件是损坏，不按正常过期静默处理。
5. `t test_attribution_store.py && t test_attribution.py` 全绿。`git add "$S/attribution.py" "$S/attribution_store.py" "$S/../agents/crash-attribution-reviewer.md" tests/test_attribution_store.py && git commit -m 'feat: freeze isolated reviews before comparison'`。

### Task 3: 人工裁定与精确过期

**Files:** 修改 `skills/report-to-crash-verify/scripts/attribution.py`、`skills/report-to-crash-verify/scripts/attribution_store.py`、`skills/report-to-crash-verify/schemas/attribution.schema.json`、`tests/test_attribution_store.py`。

1. 构造冲突 → 裁定 A → 裁定 B 取代 A。断言旧记录字节不变、只有 B 有效；无关记录更新不影响 B，相关记录删除、替换或同 ID 内容变化均使 B 失效。补过期链回退、跨条目引用、并发分叉、循环引用、缺理由负例。
2. `t test_attribution_store.py` 预期当前未支持裁定。
3. ADJUDICATION 必填裁定人、UTC 时间、决定、理由、证据引用、双方审查和对照引用及摘要、`supersedes`（首次为 null）。人工操作显式提交，不由自动分支代填。锁内校验期望前任仍是当前链头；不得按文件时间选胜者。由受信记录解析器计算完整依赖集合，不能由提交人删减。意见的 `dependencies` 是当前材料 map；对照是材料 map 加两份意见引用；裁定是材料 map 加两份意见、对照（以及非空时任选定的前任裁定）引用。`supersedes` 用 `{id,sha256}`，结构链头不用时间推断。校验当前引用的 ID 集合和每项摘要：

```python
def is_current(bound, current):
    return bool(bound) and bound == current
```

这里两参数均为同一条目、同一审查范围的规范化 ID→摘要映射，包含材料、双方意见和对照；不是整个运行的摘要。缺失、替换、追加相关材料均改变映射。损坏或无法校验的记录单独报错，不当作正常过期。
4. 读取时派生 `STALE`，不重写历史；清空当前责任结论，列出安全的过期原因码，等待新审查，绝不回退到更早意见。裁定可明确决定 `UNDETERMINED`。无历史记录的旧工作区不自动创建待办。
5. `t test_attribution_store.py` 全绿。`git add "$S/attribution.py" "$S/attribution_store.py" "$S/../schemas/attribution.schema.json" tests/test_attribution_store.py && git commit -m 'feat: append adjudications and expire only affected decisions'`。

### Task 4: 无人值守 CLI 与运行结束汇总

**Files:** 修改 `skills/report-to-crash-verify/scripts/rtc.py:425`、`skills/report-to-crash-verify/SKILL.md`；新建 `skills/report-to-crash-verify/scripts/cli_attribution.py`、`tests/test_cli_attribution.py`。

1. 临时工作区放入一致、冲突、双方未知、过期四项；让任何 `input()` 调用抛出断言错误。断言顺序变化不改变结果，冲突后的其他条目正常处理，重跑不会产生重复裁定。
2. `t test_cli_attribution.py` 预期新 CLI 尚未注册。
3. 在 `build_parser` 下复用公共参数、JSON 返回结构及错误码，新增 `rtc attribution` 子命令：`record --file` 接收独立意见，`compare` 对冻结记录作对照，`adjudicate --file` 仅显式追加人工记录，`status` 只读汇总。普通 `record` 不接受裁定。更新 Skill 运行结束步骤：对已提交的独立意见执行对照，再读取汇总；无需人工签署，不在报告渲染时执行写入。
4. 按 finding ID 稳定排序，`human_pending` 仅含未裁定冲突；`needs_review` 含 `STALE/PENDING`，`unresolved` 单列双方未知。冲突为业务状态，不作为进程失败；损坏记录不能伪装为成功，隔离出错项，继续其他条目并在最终结果返回错误。无无人值守输入时不得自动代人工作决定。
5. `t test_cli_attribution.py && "$P" "$S/rtc.py" attribution --help` 应全绿且列出四个命令。`git add "$S/rtc.py" "$S/cli_attribution.py" "$S/../SKILL.md" tests/test_cli_attribution.py && git commit -m 'feat: collect review conflicts without interactive prompts'`。

### Task 5: 报告公开投影与前 20 帧

**Files:** 修改 `skills/report-to-crash-verify/scripts/cli_reports.py:121,286,353,473,982,1158`、`skills/report-to-crash-verify/scripts/attribution.py`；测试 `tests/test_cli_attribution.py`、`tests/test_cli_review.py`。

1. 构造旧归档 249 帧（20 首、10 尾、219 省略），要求公开 JSON 仅含 20 帧，省略 229，来源不含尾帧范围；归档仍为 219。覆盖 1、19、20、21、30、31 帧。对非 CONFIRMED、无摘录及不可信绑定保持旧隐藏策略。
2. `t test_cli_attribution.py` 预期旧投影仍有尾帧。先检查 `t test_cli_review.py` 中依赖旧公开布局的断言，只更新报告断言，不放宽原始归档校验。
3. 在 `_project_row` 已有可信 `CONFIRMED` 分支调用独立视图转换，不改旧 evidence schema 和归档格式。公开视图标记 `layout=head20-v1`，不可作为原始证据再导入：

```python
def public_stack(stack):
    from copy import deepcopy
    out = deepcopy(stack)
    out['head_frames'] = out['head_frames'][:20]
    out['tail_frames'] = []
    out['omitted_frames'] = out['total_frames'] - len(out['head_frames'])
    out['source_spans'] = [s for s in out['source_spans'] if s['part'] != 'tail']
    out['layout'] = 'head20-v1'
    return out
```

4. 新增可选独立位置注释 `source_annotations`：仅接收已有、审查过、绑定同一材料摘要的 `{frame_index, project_relative_path, line, origin}`；校验可见帧索引、相对路径、正整数行号、来源 `ORIGINAL/DERIVED`，禁止宿主绝对路径。没有可信注释时写“无已核验的项目源码位置”，不是声称二进制没有调试信息。原始帧逐字保留，不用派生文本替换，不在报告阶段调用外部工具。注释不得作为认定责任的依据。
5. `_analyse` 一次读取当前审查视图，传入 `_build_rows` 和 `_project_row`。`PUBLIC_ROW_FIELDS` 增可选 `attribution`，只允许状态、当前有效责任、置信度、已批准的简短依据与分歧、裁定状态、公开引用编号和过期原因码。冲突、过期或等待时不显示当前责任；不得出现历史裁定全文、私有理由、执行者身份和完整日志。约定公开摘要单行、每项上限 512 UTF-8 字节，缺失不回退私有文本。无审查记录时省略整个字段。归属和历史 verdict 分栏，不覆盖彼此。
6. `t test_cli_attribution.py && t test_cli_review.py` 全绿，检查 `rows_sha256` 及 `_check_report` 能识别裁定、过期、公开注释变化。`git add "$S/cli_reports.py" "$S/attribution.py" tests/test_cli_attribution.py tests/test_cli_review.py && git commit -m 'feat: publish bounded reviewed summaries without changing archives'`。

### Task 6: 中英文报告与待办展示

**Files:** 修改 `skills/report-to-crash-verify/scripts/report.py:843,884,1055`、`skills/report-to-crash-verify/scripts/report_zh.py:42,136`、`skills/report-to-crash-verify/templates/finding.md`、`skills/report-to-crash-verify/templates/summary.html:693,727,829`、`tests/test_report.py`、`tests/test_zreport_zh.py`。

1. 构造缺字段、已一致、冲突、人工裁定、过期和无法确定六种公开行。断言总览和详情呈现一致；混入 HTML 标签、反引号、私有哨兵和旧尾帧哨兵。无任何摘录时仍显示已有的审查摘要。
2. `t test_report.py && t test_zreport_zh.py`，预期缺少新章节；两个套件分别确认红灯。
3. 新增独立“崩溃归属审查 / Attribution review”章节。冲突与过期优先显示“当前责任归属未确定”；已裁定只展示现行决定和公开依据。总览从完整行数组统计待裁定数、编号和其他待复核数，不以筛选结果重算。位置注释与原文分栏，省略标记在最后一条可见帧之后、SUMMARY 之前；核实空尾帧仍显示省略数。保留 16 KiB 原摘录限制。
4. Markdown 使用现有 `_md_text` 和动态围栏；中文 HTML 按上下文转义；英文交互页用 `textContent`。JSON 内嵌数据也必须走同一白名单，不把私有字段放到隐藏 DOM。检查通用“Available row data”没有重复输出完整内部对象。浏览器验收需单独记录，静态模板断言不能替代运行结果。
5. `t test_report.py && t test_zreport_zh.py` 预期全部通过。`git add "$S/report.py" "$S/report_zh.py" "$S/../templates/finding.md" "$S/../templates/summary.html" tests/test_report.py tests/test_zreport_zh.py && git commit -m 'feat: render localized review summaries and pending counts'`。

### Task 7: 迁移、回归和交付

**Files:** 修改 `docs/usage.md`、`skills/report-to-crash-verify/references/report-generation.md`、`tests/test_cli_attribution.py`。

1. 先补端到端合成测试：旧运行无审查字段可读；重复生成相同字节；新增意见 → 冲突 → 人工裁定 → 相关证据变化 → 旧裁定过期。逐步检查归档摘要不变、原始判决不被修改，旧产物能识别过期，重建后再验证。加入无关条目更新和报表写入中断回滚。
2. `t test_cli_attribution.py`，先确认遗漏的兼容路径；修复只限失败路径，不将业务分歧改为验证失败。
3. 文档明确公开 JSON 视图版本与归档布局区别、`rtc report` 重建方式、无额外签署、人工队列和四个子命令示例。旧 `20+10` 归档不迁移、不改历史，客户端不得把 `head20-v1` 当作可写 evidence。说明当前不包含自动地址转换，派生位置缺失时不填猜测值。
4. 在临时合成运行上核对 JSON、英文 Markdown/HTML、中文总览及详情，确认无私有哨兵、无尾帧、无全量日志。执行 `"$P" -m unittest discover -s tests -p 'test_*.py' -q` 和 `git diff --check`，预期零失败；报告实际测试数和跳过原因。基线 1193 项、1 跳过是历史记录，不作为本次运行证明。
5. `git add docs/usage.md "$S/../references/report-generation.md" tests/test_cli_attribution.py && git commit -m 'docs: explain review lifecycle and public stack migration'`。独立复核最终 diff、测试与浏览器验收记录，未验证部分列为限制；未经授权不合并、不推送、不更改真实案例。
