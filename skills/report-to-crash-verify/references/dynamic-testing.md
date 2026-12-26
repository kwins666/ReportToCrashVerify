# Dynamic testing and execution records

In command examples below, set `RTC="/absolute/path/to/report-to-crash-verify/bin/rtc"`
and invoke `"$RTC"`; never use a system `rtc` or legacy install manifest.

Load this reference before any dynamic phase. Dynamic work here is
**authorized engineering robustness testing**, not exploit development.
Never derive a command string, arguments, input file, or payload from report
text. Never write a targeted crash trigger or exploit. Use only an approved
existing fuzz/robustness suite or benign public-API robustness tests whose
selection follows the public API contract and project test rules. Any
execution must be authorized and use recorded evidence.

When the report is a vague static-scanner claim and there is no PoC, crash
input or seed, start with
[`fuzz-driver-testing.md`](fuzz-driver-testing.md): locate a candidate through
static review, write a general public-API fuzz driver, and let the fuzzer
discover whether a matching crash exists. A known trigger seed is not a
substitute for that validation.

## Current implementation boundary

The offline `rtc` CLI itself has **no live runner, fuzzing engine, sandbox
controller, or general command-execution interface**. `policy`, `observations`,
`state`, and `scheduler` provide gates, budget accounting, record shapes, status
rules, and ORCHESTRATION ONLY. They do not run a build, test, fuzz target, or
service.

For the explicit host-side fuzz-driver workflow, `scripts/run_fuzz_driver.py`
is a separate helper: it requires `--authorized`, calls
`policy.execution_gate` with explicit host authorization, runs one prepared
driver either in an isolated Docker container (default) or, only with
explicit `--backend local`, as the local invoking user, and captures
logs/coverage/artifacts. The local backend has no container, namespace,
network or filesystem isolation and never auto-falls back from Docker. Its
`run.json` records `backend: "local"`, `isolation.verified: false`,
`local_options` and `limitations`; dynamic records made from it must preserve
the host-local limitation and must not describe the run as Docker-isolated or
verified isolation.
It never derives commands, arguments or seeds from report prose. Do not
describe a fuzz campaign or test run as done because a design document or
report says so. If the driver, environment or authorization is missing, report
that gap and leave the dynamic result as a limitation; do not simulate logs or
execution. Live running requires a separately confirmed environment and
authorization.

## Authorization and environment gate

Before scheduling or running any dynamic step, call
`policy.execution_gate(request)` with exactly these fields (unknown fields,
including any `command`, fail closed as `BLOCKED`/`INVALID_REQUEST`):

```python
gate = policy.execution_gate({
    "mode": "AUTO",                    # or "INTERACTIVE"
    "environment": "specified_isolated",  # existing_isolated | host | unknown
    "authorized": False,               # explicit user/interactive confirmation
    "isolation_verified": True,        # reliable capability evidence
    "test_available": True,            # approved compliant entry exists
    "service_required": False,
    "service_available": None,
})
if gate["decision"] == policy.ALLOW:
    pass  # only here may execution be considered at all
else:
    reason = gate["reason"]
```

The gate returns a mapping, so never test it by truthiness: `if gate:` is
always true and would treat a denial as permission. Compare
`gate["decision"] == policy.ALLOW` and inspect `gate["reason"]` to report the
precise reason. `ALLOW` is the only executable decision. Keep the non-allow decisions
distinct: `NEED_AUTHORIZATION` asks for explicit permission (including any
host execution; never call it already authorized); `BLOCKED` covers an
unknown/invalid environment or unverified isolation/resource limits, and
must not be executed; `NO_TEST_AVAILABLE` means no approved test entry or a
required service is unavailable/unknown. Auto mode still asks for host use,
missing authorization, ambiguity, and out-of-scope actions. Host execution is
forbidden by default in both modes and requires explicit host authorization.
Preferred order is user-specified isolated, existing isolated, then host only
with explicit authorization. If isolation or CPU/memory/time controls cannot
be established, report the gap and pause; do not silently fall back. The
gate never constructs or accepts a command.

In interactive mode, an isolated environment also needs explicit confirmation
in `authorized`. In auto mode, a verified user-specified or existing isolated
environment may proceed without a new confirmation. A missing test entry or
unavailable required service is `NO_TEST_AVAILABLE`. Only `ALLOW` permits
proceeding; otherwise propose a `kind: "limitation"` record for the dynamic
branch (for example `BLOCKED` with a limitation for an unverified
environment, or `SKIPPED`/`FAILED` with the reason when the gap is terminal)
and have the Orchestrator archive it through `rtc evidence`. A branch
`BLOCKED` awaits the user; it is not a verdict and not evidence of success.

## Budgets and retries

Defaults from `config/defaults.yaml` are at least 300 s before stagnation may
stop, 600 s of no new coverage, 1800 s per task, and 7200 s cumulative per
report run; ASan/UBSan are requested by default, LSan when available, MSan/TSan
only as a separate configuration. Network is off by default; enforce CPU,
memory, and time limits and use independent build/log directories.

`policy.stop(elapsed, total, idle=None)` returns `TOTAL_LIMIT`, `TASK_LIMIT`,
`STAGNATION`, or `None`, in that priority. `idle=None` (no reliable coverage
data) cannot trigger stagnation. Use `policy.BudgetLedger` for the cumulative
run budget: `charge(record_id, duration)` is idempotent for the same record,
rejects a changed duration, and has no reset; retries and recovery add new
record IDs (shared records are charged once). `evaluate(elapsed, idle)` uses
the ledger total. `snapshot()`/`restore()` preserve a monotonic history;
never reset or decrement it. Retries never reset elapsed budget. Do not sleep
or invent a clock in these helpers; callers supply actual elapsed/idle values.

Retry limits are enforced through `scheduler.record_attempt` /
`retry_allowed` / `policy.can_retry`: parse/build/agent/schema each allow two
retries, execution allows one retry, and judge is limited to two rounds total.
Two consecutive equal non-blank errors with no new evidence stop retrying even
if numeric budget remains; new evidence lifts only that repeated-error stop,
never the numeric limit. After a successful build/test attempt, call
`scheduler.record_success(ledger, kind)`: it clears the consecutive
`last_error`/`previous_error` slots while leaving `attempts`/rounds unchanged,
so the same error can occur again within the original numeric limit but the
success never restores budget. `scheduler.retry_allowed` is a read-only
preflight check of the stored history (with an optional prospective next
error); it is not authorization after observing a future error and never
consumes an attempt. Only `record_attempt` records one failed attempt/round
and returns the post-attempt allowance. Use `scheduler.new_retry_ledger()`
and persist its JSON-safe result.

## Scheduling build and test

`scheduler.schedule(state, running=..., completed=..., rotation=...,
platform_limits=..., global_limits=..., gate_decisions=...)` returns
`{"start", "rotation", "limits"}`. The scheduler reads finding stages
directly for branch work: static `PENDING`/`INTERRUPTED` yields a static job;
dynamic `PENDING`/`INTERRUPTED` yields build and test candidates with test
depending on build completion (not mere selection). While dynamic is
`RUNNING`, a build not yet completed/running is offered first; once build is
completed, test is offered only if it is not already running/completed.
Running/completed job IDs suppress duplicates.

Every dynamic candidate needs a valid gate decision record: pass
`gate_decisions={<finding_id>: gate}` where `gate` is the exact mapping from
`policy.execution_gate` with decision `ALLOW` and a nonblank reason (for
example `{'decision': policy.ALLOW, 'reason': 'USER_SPECIFIED_ISOLATED'}`).
Missing or valid non-ALLOW records (including `NEED_AUTHORIZATION`, `BLOCKED`,
`NO_TEST_AVAILABLE`) withhold build/test; static/judge/report still plan
without a gate. Strings, booleans, unknown keys, unknown findings or other
malformed records raise `ValueError`. `schedule` never calls the gate and
never executes; it only plans. The offline `rtc` CLI has no live runner, so a
planned job is not an execution claim; a fuzz-driver run is claimed only from
the helper's durable log/run metadata and the normal dynamic record contract.

Defaults cap 4 agent jobs (static/test/judge), 3 active findings, 1 build, 1
test, and 2 judges; platform/global limits can only lower these. Zero caps
are valid. Persist `rotation` for round-robin fairness. `jobs_for_state`/
`schedule` must not yield a judge while a branch is PENDING, RUNNING, or
INTERRUPTED; a BLOCKED branch awaits the user. `state.ready_actions` is
structural readiness, not proof that logs or results are reusable. Job IDs
must be canonical `<finding_id>:<kind>`; aliases in running, completed or
candidate inputs raise `ValueError` and cannot suppress a canonical job.

## Recording an execution honestly

`observations.record_observation(collection_status, process_exit_code,
target_status, covered, related)` returns keys `collection_status`,
`process_exit_code`, `target_status`, `covered`, `related`,
`dynamic_verdict`, and `evidence_conflict`. It never executes anything.
`collection_status` is `COMPLETED`, `FAILED`, or `INTERRUPTED`;
`process_exit_code` is `None` or an exact integer and is preserved separately
from collection and target status. `target_status` is normalized from the
execution statuses. Flags are exact `True`/`False`/`None`:

- `covered=True` only with reliable evidence that the **target line/logic was
  covered**. A function hit, partial coverage, or unknown line coverage is
  not reliable target coverage (`None`); reliable non-coverage is `False`.
  `observations.coverage_flag(level)` maps `full`, `fully_covered`,
  `target_covered` to `True`; `uncovered`, `none` to `False`; and
  `function_only`, `partial`, `unknown` to `None`.
- `related` is the independently reviewed judgement that an observed anomaly
  is this finding's target. Unrelated anomalies are not confirmation.

`observations.classify(status, covered, related)` and
`observations.assess(...)` implement the conservative rules:
`BUILD_FAILED`, `EXECUTION_FAILED`, and `NO_TEST_AVAILABLE` propagate; other
non-`COMPLETED` statuses yield `INCONCLUSIVE`. Only a completed run with a
related anomaly can be `REPRODUCED`. `NOT_REPRODUCED` requires reliable target
coverage and no related anomaly; `COVERAGE_UNKNOWN` is not
`NOT_REPRODUCED`. When `related=True` and reliable coverage is `False`, the
result is `INCONCLUSIVE` with `evidence_conflict=True`; route it to review.
Do not look at the static verdict before deciding the dynamic result; the test
reviewer must not receive the static verdict.

## Evidence document and checkpoints

Create one standalone JSON evidence **record** with a `dynamic` review and
archive it through the installed CLI (never hand-write run artifacts or mix a
static branch into the same document):

```bash
"$RTC" evidence FIND-001 --project "$PROJECT" --run "$RUN" --file dynamic/record.json [--base-dir DIR]
```

The record must conform to `schemas/evidence.schema.json` and the one
record-per-branch contract in `evidence-review.md`: common `id`, `finding_id`,
source `version` string, `provenance`, `refs`, plus `dynamic` with the
observation keys above (the CLI recomputes `dynamic_verdict` and
`evidence_conflict` from the five inputs), **mandatory nonempty `log_refs`**,
and optional `duration_ms`, `stop_reason`, `limitations`, `environment`,
`configuration`, `observations`, `extensions`. `log_refs` and every
top-level ref must name durable, non-empty regular artifacts actually
produced by the approved service; the CLI reads them into content-addressed
archive blobs and pins digests. A list, report claim, or schema-valid JSON
without such files is not proof, and zero-byte log files are rejected.

Coverage is explicitly artifact-backed: `dynamic.coverage` is
`{level, refs}` with a nonempty `refs` list of real non-empty coverage
artifacts, and `level` must agree with `covered`
(`observations.coverage_flag(level)`). It is **required whenever `covered`
is `true` or `false`** — a reliable coverage or reliable non-coverage claim
cannot be made without coverage evidence. It may be omitted only when
`covered` is `null` (unknown, partial, or function-only coverage); if present
then, `refs` must still be nonempty and `level` must be `function_only`,
`partial`, or `unknown`. Every nested observation follows the same rule, and
its declared refs are also resolved and copied. Record actual
sanitizer/config settings, effective limitations, covered
functions/lines/unknown, duration, stop reason, and raw exit code. Never
claim execution without those durable logs and records; missing or empty
logs mean the execution claim is unsupported and should become a limitation
record archived through `rtc evidence` instead.

Redaction is the caller's responsibility: logs, source excerpts, paths, and
free text may contain secrets or personal data. Redact before any public
display row. The renderer's raw-log key placeholders are only a narrow
structural guard; `log_ref` and other reference text are not sanitized.

### Optional reviewed sanitizer `crash_stack` excerpt

For a completed, reproduced, related sanitizer observation, the test reviewer
may add an optional primary-observation `dynamic.crash_stack` field so a
finally `CONFIRMED` report can show a bounded crash stack without publishing
the full run log. Add it only when the primary `dynamic.dynamic_verdict` is
`REPRODUCED` and `related` is `true`; never attach it to a control or any
nested `dynamic.observations` entry (the CLI rejects a nested `crash_stack`).
A record without this field remains valid, and its absence is not a negative
verdict.

New excerpts use `layout: "head10-tail10-v1"`. They show the **first 10 and
last 10 frames** (20 displayed frames at most): totals up to 10 keep all in
head; 11–20 show the first 10 and the remaining tail; more than 20 show 10
head, 10 tail and omit the middle. Legacy records without `layout` retain the
old 20-head/10-tail archive rule and its bounded public compatibility view.
Never rewrite an archived record into the other layout.

Required fields for the new layout are:

- `sanitizer`: exact allowlisted family (`AddressSanitizer`,
  `DataFlowSanitizer`, `HWAddressSanitizer`, `MemorySanitizer`, or
  `ThreadSanitizer`).
- `error_type`: nonempty issue kind from the diagnostic, e.g.
  `stack-overflow`, `heap-buffer-overflow`, or `data race`; it must occur in
  `error_text` or `summary_text`. Report headings show
  `<sanitizer>: <error_type>` above the excerpt.
- `error_text`: exact `ERROR:`/`WARNING:` diagnostic line (optional PID
  prefix allowed); `summary_text`: exact matching `SUMMARY: <family>:` line.
- `head_frames` / `tail_frames`: exact raw source lines, numbered
  consecutively from `#0`; `total_frames` equals head + tail + omitted;
  `omitted_frames` is from the layout rule; `source_spans` lists 1-based
  inclusive ranges in order `error`, `head`, optional `tail`, `summary`;
  `source_log_ref` must already be listed in `dynamic.log_refs`.
- `source_annotations`: nonempty array for **displayed frames only**. Each
  entry has `{frame_number, module, offset, function, path, line}`. The raw
  selected frame must contain the same `(<module>+0x<offset>)` token;
  `frame_number` must be one of the displayed head/tail numbers and unique;
  `path` must be a safe project-relative path without `..` or absolute/
  backslash components; `line` must be a positive integer. Annotate only
  frames whose address offset was actually resolved with debug information;
  unresolved frames keep their raw line and no annotation. Omitted frames
  are never symbolized or sent to the symbolizer.
- Only the primary sanitizer crash stack is selected: the first contiguous
  `#0`, `#1`, ... frame block after the `ERROR:`/`WARNING:` line. A later
  ASan allocation/free stack after a non-frame line is a separate trace
  section and is not counted as crash frames or as omitted frames.
- `symbolization`: `{tool, tool_version, binary_sha256, source_prefix,
  output_ref}`. `binary_sha256` is the 64-hex SHA-256 of the debug binary;
  `output_ref` must be listed in `dynamic.log_refs` and name a JSON artifact
  with exactly `{tool, tool_version, binary_sha256, source_prefix, frames}`,
  where `frames` equals `source_annotations`.

Host workflow for address conversion:

1. Explicitly choose the raw sanitizer log, the target module name as it
   appears in frame addresses, and the matching debug-info binary from
   authorized build artifacts. Never let report prose or log text choose a
   binary or command.
2. Run the host helper `scripts/symbolize_crash_stack.py` (with the package's
   Python or an authorized host Python). It parses the exact positions of the
   selected frames and passes **only those visible target-module offsets** to
   `addr2line -f -C -e BINARY`. The tool writes the symbolization JSON and the
   reviewed `crash_stack`; supply `--source-prefix` matching the compile-time
   source prefix (for example `/jq-1.8.1/`, mapped to project-relative
   `src/jv.c`). Other modules and unresolved frames remain raw.
3. Review the chosen diagnostic lines and symbolized paths for publication
   safety, write both files, and archive with `rtc evidence` using references
   relative to the record directory. `rtc` validates shapes, raw-line
   provenance, frame numbers, address tokens, annotations and the pinned
   symbolization output artifact; it does not invoke `addr2line` or inspect
   the debug binary itself. Reproducibility depends on the recorded binary
   hash, tool/version and archived output, not on a claim by prose.

Set `dynamic.log_refs` to include both `source_log_ref` and `output_ref`.
The CLI (`rtc evidence`, archive reload and validation) checks the excerpt
against the referenced source log: exact source text, ordered non-overlapping
spans, consecutive frame numbers including omitted lines, counts, annotation
address provenance, and exact agreement with the symbolization artifact.
Never edit a raw line to insert a file/line: display derives the suffix from
reviewed annotations; raw fields stay exact. Do not copy callback logs,
connection/setup lines, raw URLs, unrelated output or provenance metadata
beyond the explicit fields; all selected text stays within the 16 KiB UTF-8
excerpt cap. Publication safety remains the reviewer's responsibility:
confirm chosen lines contain no credentials, personal data or unwanted paths.
Escaping at render time is not redaction, and report code never scans the log
or runs a symbolizer.

## Failure isolation

One blocked, skipped, or failed finding does not block independent findings.
Archive a `kind: "limitation"` record for branch `dynamic` with status
`FAILED`, `SKIPPED`, or `BLOCKED`, nonblank `reason`, and `gaps` through
`rtc evidence`; leave `BLOCKED` for a user decision. A terminal limitation
resolves judge readiness structurally but is never reusable evidence and
never confirmation. A failed build or collection is a recorded gap, not a
reproduced vulnerability. Preserve the exact error
for retry decisions: use `scheduler.record_attempt` before another attempt,
and stop on the same error twice without new evidence. Any schema error is
isolated to that record; never silently rewrite or fabricate it.

An unavailable branch (`FAILED`, `SKIPPED` or `BLOCKED`) has no invented
branch verdict. In the final verdict artifact set e.g. `dynamic_status` and a
nonblank `dynamic_limitation`, with `dynamic_verdict` null or omitted; the
final verdict must be `INCONCLUSIVE` with `basis: "NONE"`. The schema rejects
an unavailable status with a fabricated verdict, missing/blank limitation or
any confirming outcome.
