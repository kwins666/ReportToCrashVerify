# Sanitizer Crash Stack Excerpts Implementation Plan

> **For Claude:** Use `${SUPERPOWERS_SKILLS_ROOT}/skills/collaboration/executing-plans/SKILL.md` to implement this plan task-by-task.

**Goal:** When a finding is finally `CONFIRMED`, include a reviewed, provenance-checked sanitizer crash-stack excerpt in the generated report, without publishing the full run log.

**Architecture:** An optional `dynamic.crash_stack` field records exact lines from a referenced sanitizer log: the `ERROR` line, at most the first 20 frames, at most the last 10 frames, and the `SUMMARY` line. `rtc evidence` verifies the selected lines and frame counts against the source artifact before pinning it; `rtc report` copies the field only from the current trusted verdict's bound dynamic evidence and only for a `CONFIRMED` verdict. JSON, Markdown, English HTML and Chinese HTML render the same reviewed excerpt. No report code parses a run log.

**Tech Stack:** Python 3.14 standard library, `unittest`, JSON Schema Draft 2020-12 through the existing `jsonschema` dependency, existing offline HTML templates and vanilla JavaScript. No new dependency.

---

## Starting point and working rules

Work in `${PROJECT_ROOT}/.worktrees/v0.3-docker-validation` on `feature/v0.3-docker-validation`. The baseline is commit `a625840`; the pre-feature suite is 1126 tests passing with one skip. All paths below are relative to that worktree.

Use `.venv/bin/python`. A targeted test command is:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts" .venv/bin/python -m unittest discover -s tests -p 'test_crash_stack.py' -v
```

The full-suite command is:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts" .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -q
```

The path `bench/` is under the main worktree, not this branch. Do not edit the published run in `bench/` until Task 6's acceptance steps; the review run is evidence, not a fixture for unit tests.

The plan file itself is initially uncommitted. Commit it in Task 1 before editing production code, or in a dedicated docs commit before starting.

The approved rules are:

- Only a final `CONFIRMED` row projects `crash_stack`. A `LIKELY_TRUE`, `INCONCLUSIVE`, incomplete, retracted or historical record must not expose it in a report.
- Only the primary reproduced, related sanitizer observation may carry the field. Control runs and unrelated crashes cannot.
- A reviewer supplies the excerpt; the report renderer never searches a log for a crash or chooses a stack.
- The excerpt is exact source text, not a sanitizer transcription: `ERROR` line, first up-to-20 frames, optional omission marker/count, last up-to-10 frames, and `SUMMARY`. With at most 30 total frames, all frames are shown and no omission marker is emitted.
- A present-but-invalid excerpt is a hard evidence-archive error. A missing excerpt remains legal for old records and for evidence without an accepted sanitizer crash stack.
- Only this reviewed excerpt enters a public row. Callback counters, connection setup lines and the rest of the raw log do not. Rendering is not redaction: the reviewer must ensure the chosen lines are publication-safe, and the renderer still escapes them.

### Task 1: Define the schema and the pure excerpt validator/formatter

**Files:**
- Create: `skills/report-to-crash-verify/scripts/crash_stack.py`
- Create: `tests/test_crash_stack.py`
- Modify: `skills/report-to-crash-verify/schemas/evidence.schema.json`

Use a new module for semantics/formatted text so `cli_review.py` and both report renderers share one rule. Keep artifact I/O in `cli_review.py`.

The exact top-level observation passed to the validator is `record['dynamic']`, not a nested control observation. The field has this shape:

```json
{
  "sanitizer": "AddressSanitizer",
  "error_text": "==13769==ERROR: AddressSanitizer: stack-overflow on address ...",
  "summary_text": "SUMMARY: AddressSanitizer: stack-overflow ...",
  "head_frames": ["    #0 0x... in ...", "... 20 entries"],
  "tail_frames": ["    #239 0x... in ...", "... 10 entries"],
  "total_frames": 249,
  "omitted_frames": 219,
  "source_log_ref": "logs/asan.log",
  "source_spans": [
    {"part": "error", "start_line": 543, "end_line": 543},
    {"part": "head", "start_line": 544, "end_line": 563},
    {"part": "tail", "start_line": 783, "end_line": 792},
    {"part": "summary", "start_line": 794, "end_line": 794}
  ]
}
```

The provenance keys are deliberately not `log`, `trace`, `stacktrace`, `raw_log` or another key already rewritten by `report._redact_raw_logs`; keep those names when implementing the schema and tests.

**Step 1: Write failing tests for the layout rule and a valid excerpt.**

In `tests/test_crash_stack.py`, add a synthetic log builder that does not call the function under test to decide its own layout. For totals 1, 20, 25, 30, 31 and 249, the expected `(head, tail, omitted)` values are respectively `(1,0,0)`, `(20,0,0)`, `(20,5,0)`, `(20,10,0)`, `(20,10,1)` and `(20,10,219)`. Build source lines as: an unrelated preamble, a sanitizer `ERROR` line, consecutively numbered frame lines `#0` through `#(N-1)`, an unrelated callback line, and a `SUMMARY` line. Derive 1-based inclusive `source_spans` from that array; include a `tail` span only when `tail_frames` is nonempty.

The validator API is:

```python
from crash_stack import (
    MAX_EXCERPT_BYTES, frame_layout, format_excerpt,
    validate_record_crash_stack,
)

cs, dynamic, artifacts = valid_case(40)
validate_record_crash_stack({"dynamic": dynamic}, artifacts)  # must return None
self.assertEqual(frame_layout(40), (20, 10, 10))
self.assertIn("... 10 frames omitted ...", format_excerpt(cs))
```

Also assert `intake.validate_document("evidence", record)` rejects malformed field types and accepts the valid optional field. Existing dynamic records with no `crash_stack` must continue to validate.

**Step 2: Run the new test file and confirm it fails.**

Run the targeted command at the top of this plan.

Expected: import/implementation failure because `crash_stack` and the schema definition do not exist yet.

**Step 3: Add `$defs.crashStack` and `$defs.crashStackSpan` to the evidence schema.**

Add a `"crash_stack": {"$ref": "#/$defs/crashStack"}` property to the object in the second `allOf` branch of `$defs.dynamicReview` (the branch that already defines `log_refs`, `observations`, `configuration` and `extensions`). Do not add it to `$defs.observation`; it belongs only to the primary dynamic record. Keep it optional.

The schema must require and type the keys in the example above, disallow extra keys in the new objects, cap `head_frames` at 20 items and `tail_frames` at 10, require at least one head frame, and require `source_spans` entries with exactly `part` (one of `error`, `head`, `tail`, `summary`), positive integer `start_line`, and integer `end_line`. Cross-field numbers, actual frame counts and text provenance are checked in Python, not approximated with an oversized JSON Schema `if` tree.

**Step 4: Implement the pure module.**

Provide these constants and signatures:

```python
MAX_HEAD_FRAMES = 20
MAX_TAIL_FRAMES = 10
MAX_EXCERPT_BYTES = 16 * 1024

def frame_layout(total_frames):
    """Return (shown_head, shown_tail, omitted)."""

def validate_record_crash_stack(record, artifacts):
    """Raise ValueError unless the optional excerpt matches its source log."""

def format_excerpt(value, *, omitted_label="... {count} frames omitted ..."):
    """Join ERROR, head, optional localized marker, tail and SUMMARY."""
```

`frame_layout` rejects booleans/non-integers and zero. For `total <= 20`, show all frames in `head_frames`; for `21..30`, show 20 at the head and the remainder at the tail with zero omitted; for `>30`, show exactly 20 head and 10 tail and omit the rest.

`validate_record_crash_stack` is a no-op when `dynamic.crash_stack` is absent. It also rejects `crash_stack` on any nested `dynamic.observations` control entry even when the primary entry has none. When the primary field is present, it enforces all of the following, raising `ValueError` with a specific message:

- `dynamic.dynamic_verdict == "REPRODUCED"`, `dynamic.related is True`, and `source_log_ref` is in `dynamic.log_refs`.
- The named artifact exists in the supplied ref-to-bytes mapping, decodes as UTF-8, and is read with ordinary line boundaries for 1-based inclusive spans. Span bounds are valid; `source_spans` has the ordered parts `error`, optional `head` (always), optional `tail` only when `tail_frames` is nonempty, and `summary`. Roles are unique and ranges do not overlap/reverse.
- `error_text`, `summary_text`, each head frame and each tail frame equal their cited source lines exactly. Frame entries and the error/summary strings are single-source-line strings.
- `sanitizer` is one of an explicit allowlist of standard families whose diagnostics can use the supported same-name anchored form (AddressSanitizer, DataFlowSanitizer, HWAddressSanitizer, MemorySanitizer, ThreadSanitizer; unsupported LeakSanitizer/UndefinedBehaviorSanitizer formats are not claimed). `error_text` must start with the optional-sanitizer-PID then `ERROR:`/`WARNING:` plus the exact allowlisted family name and colon; `summary_text` must start with `SUMMARY: <exact-name>:`. A generic log label such as `parser`, a superstring name and an embedded `ERROR:` substring are rejected, so ordinary log text cannot be relabelled as a sanitizer diagnostic.
- Each frame line matches `^\s*#([0-9]+)\s` using ASCII digits with a canonical decimal label (no leading zero like `#00`, no Unicode digits, no integer conversion of oversized labels), and the consecutive expected frame number. The first head frame is `#0`. The last tail frame is `#(total_frames - 1)`. For a displayed tail, its numbers continue the sequence. Every frame-like line between the ERROR and SUMMARY spans must equal the cited head + omitted gap + tail sequence: an extra uncited frame before the head or after the tail cannot hide behind an undercounted `total_frames`/absent tail.
- `total_frames == len(head_frames) + len(tail_frames) + omitted_frames` and equals `frame_layout(total_frames)`'s head/tail/omitted counts. For a gap, the source lines strictly between the head and tail spans are exactly the omitted consecutive frame lines; the count is not merely trusted from the JSON. For an unomitted tail, the spans are adjacent.
- The sum of the UTF-8 byte lengths of the selected strings is at most `MAX_EXCERPT_BYTES`. Never truncate a stored frame.

`format_excerpt` returns `error_text`, the head entries, an omission marker only when the validated count is nonzero, the tail entries, and `summary_text`, one per line. Use `html.escape` later in each renderer, not here.

**Step 5: Add negative tests and run them green.**

Use `self.subTest` to cover at least: non-`REPRODUCED`, `related=False`, source ref not in `log_refs`, missing/unreferenced artifact, invalid UTF-8, out-of-range/reversed spans, duplicate/misordered/extra span role, one altered character in error/head/tail/summary, a nonframe line in the gap, skipped or out-of-order frame number, wrong total, wrong omitted count, tail content with no omitted marker when 31+ frames, oversized selected text, a non-sanitizer `ERROR` line, a mismatched summary sanitizer, and a valid 20-frame/25-frame/249-frame stack. Assert rejection is a `ValueError`, never a shortened excerpt.

Run the targeted command and then the existing quick report/schema tests. Expected: all pass.

**Step 6: Commit.**

```bash
git add skills/report-to-crash-verify/schemas/evidence.schema.json \
  skills/report-to-crash-verify/scripts/crash_stack.py \
  tests/test_crash_stack.py \
  docs/plans/2026-12-20-sanitizer-crash-stack-excerpts.md
git commit -m "feat: define reviewed sanitizer crash stack excerpts"
```

### Task 2: Bind provenance checks to evidence archiving and archive reloads

**Files:**
- Modify: `skills/report-to-crash-verify/scripts/cli_review.py`
- Modify: `tests/test_cli_review.py`

**Step 1: Add failing process tests using the existing `ReviewCliTestCase` fixture.**

In a new class near `EvidenceArchiveTests`, overwrite `logs/run.txt` through `write_input` with the synthetic sanitizer log from Task 1 and add a valid `crash_stack` to `dynamic_record(...)` (default refs already name `logs/run.txt`). Call the existing `self.evidence(record)` helper. Assert success, `data.kind == "dynamic"`, the archive record contains the field, `load_archived_record(self.run_dir, record_id)["record"]["dynamic"]["crash_stack"]` equals it, and `rtc validate` remains valid.

Then make one bad field value (start with a one-character mismatch in `head_frames[0]`) and call `self.evidence(bad, name="bad.json", code=2)`. Assert `BAD_ARGUMENTS`, a message naming the crash-stack provenance problem, no archive under the bad id, and no change to the state. Also test `LIKELY`/control-like input: a non-`REPRODUCED` or non-related dynamic record is rejected even if its text/spans look structurally valid. A record without `crash_stack` still archives exactly as before.

Finally test reload protection: after archiving a valid record, tamper the archived `record.json` and rewrite its manifest's `record_sha256`/`record_size` to the tampered canonical record while leaving the original valid blob. Write that altered manifest with the same canonical serializer (`state._serialize` or equivalent), not plain `json.dumps`, so the canonical-manifest check cannot pass for the wrong reason. Include a control assertion that an untouched pair still validates or that the provenance validator is reached. The tampered archive's digests are self-consistent, but `cli_review._inspect_archive` must set `valid=False` and `cli_review.load_archived_record` must refuse it. This proves validation is not only an input-time check.

**Step 2: Run the new tests and verify they fail because the archive accepts bad excerpts.**

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests -p 'test_cli_review.py' -v
```

**Step 3: Wire the single validator into both archive paths.**

Import the module near the other script imports. Immediately after `artifacts = _read_artifacts(base, refs)` in `archive_evidence`, pass `dict(artifacts)` to `crash_stack.validate_record_crash_stack(record, artifacts)`; a `ValueError` becomes `_bad(str(exc))`. This occurs before `_build_manifest` and before any staging/state write, so a rejection leaves no archive and no state change.

In `_manifest_matches`, accumulate the already-read blob bytes in a local `{entry["ref"]: blob}` mapping while verifying manifest entries. After the entry loop and before the execution-provenance branch, for `kind == "dynamic"` call the same validator against the accumulated artifacts; any `(ValueError, TypeError, KeyError, UnicodeError)` makes `_manifest_matches` return `False`. Do not add a second provenance implementation and do not change `_all_reference_values`: `source_log_ref` is required to be a member of the existing `dynamic.log_refs`, so no new artifact list or manifest format is needed.

**Step 4: Run the focused archive/verdict tests and full suite.**

Target `test_cli_review.py`; then run the full-suite command from the header. Expected: all existing and new tests pass, with only the pre-existing skip.

**Step 5: Commit.**

```bash
git add skills/report-to-crash-verify/scripts/cli_review.py tests/test_cli_review.py
git commit -m "feat: verify crash stack provenance during evidence archival"
```

### Task 3: Project only the current verdict-bound excerpt, and only for `CONFIRMED`

**Files:**
- Modify: `skills/report-to-crash-verify/scripts/cli_reports.py`
- Modify: `tests/test_cli_review.py`

**Step 1: Add a failing end-to-end CLI test in `test_cli_review.py`.**

Create a helper in the test class that returns the synthetic valid `crash_stack` for the current `logs/run.txt`. Archive a confirmed static record and a reproduced dynamic record carrying that field (`archive_pair` accepts these), call `rtc verdict`, then `rtc report --locale zh-CN`. Read `reports/summary.json`; assert row `FIND-001` has the exact structured `crash_stack`, including all 20 head frames, 10 tail frames, counts and source spans. Also assert the public row's existing `evidence_refs`/`verdict_ref` remain unchanged.

Add a separate test proving eligibility rather than relying only on successful projection:

- Before `rtc verdict`, calling `rtc report` produces an incomplete row with no `crash_stack` key.
- With a trusted verdict whose `verdict` is not `CONFIRMED` (a unit projection with a `LIKELY_TRUE` verdict document is enough), no `crash_stack` key is added even if a candidate is supplied.
- Replace the dynamic branch with a newer reproduced record without `crash_stack`; archive it, resolve the verdict again, regenerate. The new row has no old excerpt, and the old archived record remains owned by history only.
- If a valid confirmed row is projected and the report is regenerated from the same state, the report is idempotent. Any direct change to the row's `crash_stack` makes report freshness fail until it is regenerated.

**Step 2: Run the new test and verify `crash_stack` is missing from the report row.**

Use the `test_cli_review.py` discover command. Expected failure is specifically an absent `crash_stack` key, not a failed archive or verdict.

**Step 3: Extend `_project_row`, `_build_rows` and `_analyse`.**

Give `_project_row` a keyword-only `crash_stack=None` and `_build_rows` a `trusted_crash_stacks=None` mapping. `_project_row` adds `row["crash_stack"] = copy.deepcopy(crash_stack)` only when the supplied verdict is a mapping with `verdict == "CONFIRMED"` and a candidate exists. It never derives a candidate from other fields. Add `"crash_stack"` to the documented `PUBLIC_ROW_FIELDS` allowlist; do not bulk-copy verdict or evidence mappings.

In `_analyse`, after `check_judge` has produced a trusted `verdict_doc`, build a local `trusted_crash_stacks` map. For a finding:

1. Require the trusted verdict's `verdict` to be `CONFIRMED`.
2. Read only `verdict_doc["extensions"]["evidence_record_ids"]["dynamic"]`.
3. Require the resolved dynamic branch's `record_id` to equal that id, its `record_id` to have `resolved=True`, and the corresponding `archive_map` entry to be valid and of kind `dynamic`.
4. Copy only `archive["record"]["dynamic"].get("crash_stack")` when it is a mapping. Do not iterate other archive records or inspect logs.

Pass this map into the one `_build_rows(...)` call that feeds public projection, report freshness checking, and `report_run`. `report_run` already regenerates rows from `_analyse(..., use_manifest_projection=False)` and includes rows in `rows_sha256`, so the new field should flow through existing report manifest validation and invalidation without a new manifest key. Keep the candidate absent for incomplete rows and for any non-confirmed verdict.

**Step 4: Run tests and verify projection and freshness behavior.**

Run `test_cli_review.py`, `test_report.py`, and the full suite. Expected: the confirmed report row contains only structured excerpt data, no raw source log content; old excerpt disappears after branch replacement + re-verdict + regenerate; the exact pre-existing report/manifest schema remains.

**Step 5: Commit.**

```bash
git add skills/report-to-crash-verify/scripts/cli_reports.py tests/test_cli_review.py
git commit -m "feat: project reviewed crash stacks only for confirmed reports"
```

### Task 4: Render the bounded excerpt in English Markdown views

**Files:**
- Modify: `skills/report-to-crash-verify/scripts/report.py`
- Modify: `skills/report-to-crash-verify/templates/finding.md`
- Modify: `tests/test_report.py`

**Step 1: Add failing renderer tests with a structured fixture in `test_report.py`.**

With `render([row])`, where the row has `final_verdict: CONFIRMED` and a 249-frame crash stack, assert `md` contains a `Sanitizer crash stack` section, the `ERROR` line, frame `#0`, the exact marker `... 219 frames omitted ...`, frame `#248`, the `SUMMARY` line, the source log ref and its line spans. Assert the complete middle range (`#20` through `#238`) is not present, and assert a sentinel line from the larger test log that was not copied into `crash_stack` is absent. The single-finding `render_finding(row)` returns a Markdown **string** directly and must contain the same block; do not index it as a mapping or change its return type.

Test short inputs: a 10-frame stack emits all 10 with no omission marker; a 25-frame stack emits 20 head and 5 tail with no omission marker. Include a frame containing `<script>`/HTML and backticks; assert Markdown has an HTML-escaped code-fenced literal and no raw `<script>` markup. Assert `json.loads(render([row])["json"])["rows"][0]["crash_stack"]` equals the structured input exactly.

**Step 2: Run `test_report.py` and see the section tests fail.**

**Step 3: Add one Markdown helper built on `crash_stack.format_excerpt`.**

In `report.py`, import the new module. Generalize the safe dynamically sized fence used by `_md_fenced_json` into a text helper: HTML-escape the assembled text with `quote=False`, choose a backtick fence of `max(3, longest_run + 1)` so it is longer than any backtick run in it, and wrap as a `text` fenced block. Do not split lines into inline Markdown and do not put stack text into HTML markup. Build a section that shows the heading `Sanitizer crash stack`, the fenced excerpt, and a source caption listing `source_log_ref` and the line span roles (`error 543`, `head 544-563`, etc.). The **whole caption**, including the untrusted `source_log_ref` and backticks/autolink-like text such as ``logs/www.example.com/a`b.log``, must pass through `_md_text`, not merely HTML escaping. This is the only place that assembles the omission marker for English: call `format_excerpt(crash_stack, omitted_label="... {count} frames omitted ...")`.

In `_markdown`, after the existing `- References:` line for each row that has a `crash_stack` mapping, append the section. Add a `{{CRASH_STACK}}` placeholder to `templates/finding.md` between `{{REFERENCES}}` and `## Available row data`; in `render_finding`, set it to the section for rows with the field and to an empty string otherwise. Keep the existing title/text escaping helpers for source metadata. Do not depend on `final_verdict` again at this rendering layer: the projection is the gate, and the low-level renderer contract accepts already-allowlisted public rows.

**Step 4: Run `test_report.py` and verify exact output, escaping, boundaries and no-log-leak assertions.**

**Step 5: Commit.**

```bash
git add skills/report-to-crash-verify/scripts/report.py \
  skills/report-to-crash-verify/templates/finding.md tests/test_report.py
git commit -m "feat: render bounded sanitizer stack excerpts in Markdown reports"
```

### Task 5: Render the same excerpt in English interactive HTML and Chinese reports

**Files:**
- Modify: `skills/report-to-crash-verify/templates/summary.html`
- Modify: `skills/report-to-crash-verify/scripts/report_zh.py`
- Modify: `tests/test_report.py`
- Modify: `tests/test_zreport_zh.py`

**Step 1: Add failing presentation tests.**

In `test_report.py`, use the confirmed row fixture and assert the interactive HTML template includes safe rendering hooks such as `function crashStackText(stack)`, `function appendCrashStack(panel, row)`, `pre.textContent = crashStackText(crashStack)`, and a call to `appendCrashStack(panel, row)` inside `openDetail`. Assert the crash text is not interpolated into raw HTML with `innerHTML`; the existing forbidden-token test must stay green. HTML source must not contain an unescaped `<script>` payload supplied as a frame line. Since this suite does not execute a browser, describe this as static HTML/JS contract coverage, not browser acceptance.

In `test_zreport_zh.py`, call `report_zh.render_summary` and `report_zh.render_finding` on a row with the real-shaped 249-frame fixture. Assert both contain `Sanitizer 崩溃栈`, `ERROR`, `#0`, the localized marker `…… 省略 219 帧 ……`, `#248`, `SUMMARY`, the source reference and span numbers. Assert frames `#20`..`#238` are omitted and HTML-special characters in one frame are escaped. Assert a row without `crash_stack` has no new heading. Do not assert byte-identical old HTML: adding CSS/JS/template code may make every pre-existing report artifact stale until `rtc report` regenerates it. For direct low-level calls with a malformed non-mapping `crash_stack`, guard with `isinstance(..., Mapping)` rather than raising an unindexed `KeyError`/`TypeError`.

**Step 2: Run the report tests and see the new assertions fail.**

**Step 3: Add the English interactive detail section.**

Add `.crash-stack { white-space: pre-wrap; overflow-wrap: anywhere; }` styling near the existing `.json-view` rules. Add three small JS helpers: `crashStackText` reads the structured fields and joins ERROR/head; emits `... <count> frames omitted ...` only when the count is positive; then joins tail/SUMMARY. `crashStackSourceText` formats the source ref and role/line ranges. `appendCrashStack` returns immediately when `!isObject(row.crash_stack)`, otherwise appends a `section.detail-section` with an `h4` heading, a `<pre class="crash-stack">` whose `.textContent` is the excerpt, and a muted source paragraph. Call it from `openDetail` after the evidence/log references section and before the available-row-fields section. Use only `element`/`textContent`, never HTML string interpolation or `innerHTML`.

**Step 4: Add the localized Chinese presentation.**

In `report_zh.py`, import `format_excerpt`. Add one helper used by both `render_summary` and `render_finding` to produce an escaped section headed `Sanitizer 崩溃栈`, a `<pre>` containing `format_excerpt(crash_stack, omitted_label="…… 省略 {count} 帧 ……")`, and an escaped caption containing the source log ref and span roles. Include it inside the per-row problem details in the Chinese summary and on the independent detail page. Add `pre{white-space:pre-wrap;overflow-wrap:anywhere}` to the inline CSS. Do not display a section for rows without the field or display any source log beyond the reviewed excerpt.

**Step 5: Run `test_report.py`, `test_zreport_zh.py`, and the full suite; commit.**

```bash
git add skills/report-to-crash-verify/templates/summary.html \
  skills/report-to-crash-verify/scripts/report_zh.py \
  tests/test_report.py tests/test_zreport_zh.py
git commit -m "feat: render reviewed crash stacks in HTML and Chinese reports"
```

### Task 6: Document the contract, run real-case acceptance, and verify the whole suite

**Files:**
- Modify: `skills/report-to-crash-verify/references/report-generation.md`
- Modify: `skills/report-to-crash-verify/references/dynamic-testing.md`
- Modify: `skills/report-to-crash-verify/agents/test-reviewer.md`
- Modify: `skills/report-to-crash-verify/SKILL.md`
- Modify: `skills/report-to-crash-verify/references/evidence-review.md`
- Modify: `skills/report-to-crash-verify/scripts/cli_reports.py` module docstring
- Modify: `docs/design-v0.3.md` and/or `docs/usage.md` where the current public-row/report contract is described
- No production verification logs are committed; acceptance updates artifacts under the main worktree's `bench/`.

**Step 1: Update the written contract without contradicting existing redaction rules.**

In `report-generation.md`, change the absolute “logs, evidence prose ... never embedded” wording to state the narrow exception: only the reviewed structured `crash_stack` excerpt is projected, only for a current trusted `CONFIRMED` verdict, and all other raw logs/prose remain excluded. Document the exact field, caps (20/10/30-boundary rule), optionality, no-scanning rule, line provenance, and that a missing field is not a negative verdict. Keep the redaction warning: reviewer attests the selected lines are safe to publish; escaping is not sanitization. Also update the inaccurate no-raw-log statements in `cli_reports.py`'s module docstring and `references/evidence-review.md` so all descriptions agree that the narrowly validated `crash_stack` display field is the sole excerpt exception. Template/CSS changes may make existing report artifacts stale; `rtc report` regenerates them and is the intended upgrade path.

In `dynamic-testing.md` and `agents/test-reviewer.md`, add an actionable instruction for a reproducing sanitizer observation: include the optional field only for the primary reproduced, related observation; choose exact source lines; use `ERROR`, first up-to-20 frames, optional last-up-to-10, `SUMMARY`; state all/counts and spans; do not copy callback logs, raw URLs, unrelated output, or reword frames. Explain that the CLI rejects mismatched source lines/counts and that a control run cannot carry the field. In `SKILL.md` add a short report-contract note. Update the existing design/usage contract sentences found by `grep -RIn "never embedded\|raw logs\|not projected" docs skills/report-to-crash-verify` only where they are made inaccurate by the exception.

Run the docs-focused tests already present and inspect the diff. Commit:

```bash
git add skills/report-to-crash-verify/references/report-generation.md \
  skills/report-to-crash-verify/references/dynamic-testing.md \
  skills/report-to-crash-verify/agents/test-reviewer.md \
  skills/report-to-crash-verify/SKILL.md \
  skills/report-to-crash-verify/references/evidence-review.md \
  skills/report-to-crash-verify/scripts/cli_reports.py \
  docs/design-v0.3.md docs/usage.md
git commit -m "docs: define reviewed sanitizer crash stack reporting"
```

**Step 2: Run the pre-acceptance full suite.**

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts" .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -q
```

Expected: exit 0, all tests passing, one existing skip; the count is larger than the baseline 1126 because of the new tests.

**Step 3: Build a new real-but-derived evidence record from the archived ASan log.**

Use the already captured `bench/case-001/lab/results/asan/results/asan-default-8192/probe.log` and the current `CASE001-DYNAMIC-002` record. Do not use Docker again and do not edit the archived record. The observed real anchors are:

| Part | Inclusive source lines |
| --- | ---: |
| `ERROR` | 543 |
| head frames `#0`–`#19` | 544–563 |
| tail frames `#239`–`#248` | 783–792 |
| `SUMMARY` | 794 |

The log has 249 frames, so a conforming excerpt has 20 head frames, 10 tail frames and `omitted_frames: 219`. Derive the strings by reading those exact 1-based lines from the file, not by retyping stack frames. Keep `source_log_ref` as `lab/results/asan/results/asan-default-8192/probe.log` (it is already a `dynamic.log_refs` entry). Set the new evidence record id to `CASE001-DYNAMIC-003` so the archived `CASE001-DYNAMIC-002` remains immutable. This is a new primary-observation record of the same reviewed ASan run; do not copy the field to a control observation. Before writing the public excerpt, confirm the selected lines contain no credentials or user-specific paths (the current real lines contain compiler/runtime paths such as `/work/build/...` and sanitizer source paths, not the host home directory); if that changes, stop and request a safe reviewed excerpt instead of silently redacting source lines.

First exercise `rtc evidence` against a temporary copy of the existing run workspace, not the published one. From this worktree, derive the record and run the actual v0.3 CLI through its checkout interpreter:

```bash
cd "${PROJECT_ROOT:?Set PROJECT_ROOT}"/.worktrees/v0.3-docker-validation
CASE="${PROJECT_ROOT:?Set PROJECT_ROOT}"/bench/case-001
PY="$PWD/.venv/bin/python"
RTC="$PWD/skills/report-to-crash-verify/scripts/rtc.py"
OUT="$(mktemp -d /tmp/rtc-case001-crash-stack.XXXXXX)"
cp -R "$CASE/rtc-workspace/." "$OUT/"
PROPOSED=/tmp/rtc-case001-dynamic-003.json
"$PY" - "$CASE" "$OUT" "$PROPOSED" <<'PY'
import json
import re
import sys
from pathlib import Path

case, out, proposed = map(Path, sys.argv[1:4])
record = json.loads((out / 'runs/20261220-202649/evidence/'
                     'CASE001-DYNAMIC-002/record.json').read_text('utf-8'))
lines = (case / 'lab/results/asan/results/asan-default-8192/probe.log').read_text(
    'utf-8').splitlines()
assert len([line for line in lines if re.match(r'^\s*#\d+\s', line)]) == 249
record['id'] = 'CASE001-DYNAMIC-003'
record['dynamic']['crash_stack'] = {
    'sanitizer': 'AddressSanitizer',
    'error_text': lines[542],          # source line 543
    'summary_text': lines[793],        # source line 794
    'head_frames': lines[543:563],     # source lines 544-563
    'tail_frames': lines[782:792],     # source lines 783-792
    'total_frames': 249,
    'omitted_frames': 219,
    'source_log_ref': 'lab/results/asan/results/asan-default-8192/probe.log',
    'source_spans': [
        {'part': 'error', 'start_line': 543, 'end_line': 543},
        {'part': 'head', 'start_line': 544, 'end_line': 563},
        {'part': 'tail', 'start_line': 783, 'end_line': 792},
        {'part': 'summary', 'start_line': 794, 'end_line': 794},
    ],
}
proposed.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n',
                    'utf-8')
PY
"$PY" "$RTC" evidence FIND-001 --project "$CASE/source/curl-7.73.0" \
  --output "$OUT" --run 20261220-202649 --file "$PROPOSED" --base-dir "$CASE"
"$PY" "$RTC" verdict FIND-001 --project "$CASE/source/curl-7.73.0" \
  --output "$OUT" --run 20261220-202649
"$PY" "$RTC" report --locale zh-CN --project "$CASE/source/curl-7.73.0" \
  --output "$OUT" --run 20261220-202649
"$PY" "$RTC" validate --project "$CASE/source/curl-7.73.0" \
  --output "$OUT" --run 20261220-202649
```

Expected verdict remains `FINAL / CONFIRMED / DYNAMIC_ONLY / HIGH`; validate exits 0 with all checks green. Inspect the copied report:

- `reports/summary.json` row `FIND-001` contains a structured `crash_stack` equal to the new record.
- `reports/summary.zh-CN.html`, `reports/findings/FIND-001.html`, and English outputs regenerated from the same state contain `ERROR: AddressSanitizer: stack-overflow`, frames `#0`, the omitted marker for 219 frames, frame `#248`, and `SUMMARY: AddressSanitizer: stack-overflow`.
- The report does not contain `CALLBACK skip=`, `PROBE_RESULT`, `FTP_BIND`, or `SERVER_ERROR`, and its rendered stack section is much smaller than the 40,136-byte raw log.
- `git` shows no code changes outside the v0.3 worktree except the pre-existing main-worktree `bench/` acceptance output; archived evidence remains digest-pinned.

After the temporary-copy run passes, apply the same new record through `rtc evidence` to the real `bench/case-001/rtc-workspace`, then regenerate verdict/report there and validate. Preserve `CASE001-DYNAMIC-002`; do not overwrite its record or reopen old verdict bodies. If anything in the acceptance reveals a bug, fix/test in the worktree and rerun this step on a fresh copy before touching the real workspace.

**Step 4: Final review and completion.**

Review the cumulative diff for these invariants: no scanner in report code; no source log bytes added to public rows except the validated excerpt fields; old records validate; non-confirmed rows do not project; all HTML/Markdown text is escaped; all localized templates validate/freshness tests pass; docs match actual limits. Run the full suite once more after any fixes. Commit only source/tests/docs from this plan, not `bench/` outputs.

Expected final state: targeted and full suites exit 0 (one pre-existing skip); `rtc validate` exits 0 after acceptance; the confirmed real-case report shows the sanitizer stack excerpt and not the full run log.
