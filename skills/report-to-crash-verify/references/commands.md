# CLI commands and records

This page is the compact command and record index for the portable `rtc`
launcher. Phase-specific rules remain authoritative in
[`report-parsing.md`](report-parsing.md),
[`static-review.md`](static-review.md),
[`dynamic-testing.md`](dynamic-testing.md),
[`evidence-review.md`](evidence-review.md),
[`verdict-rules.md`](verdict-rules.md), and
[`report-generation.md`](report-generation.md).

For this portable package, invoke the launcher by its own path:

```bash
RTC="/absolute/path/to/report-to-crash-verify/bin/rtc"
"$RTC" init --project "$PROJECT" --mode auto
"$RTC" import --project "$PROJECT" --run "$RUN" --format json --file report.json --mapping @mapping.json
"$RTC" list --project "$PROJECT" --run "$RUN"
"$RTC" show FIND-001 --project "$PROJECT" --run "$RUN"
"$RTC" evidence FIND-001 --file static/record.json --project "$PROJECT" --run "$RUN"
"$RTC" evidence FIND-001 --file dynamic/record.json --project "$PROJECT" --run "$RUN"
"$RTC" verdict FIND-001 --project "$PROJECT" --run "$RUN"
"$RTC" report --project "$PROJECT" --run "$RUN"
"$RTC" validate --project "$PROJECT" --run "$RUN"
```

Legacy installed-manifest usage is documented in
[`upgrade.md`](upgrade.md). Only that legacy compatibility path uses the old
`"$RTC_PY" "$RTC_ENTRY"` spelling (where `RTC_ENTRY` was `scripts/rtc.py`);
all portable examples in this package use `bin/rtc`, and a portable path is
never obtained from a legacy manifest or virtual environment.

## Response envelope and exit codes

Every invocation writes exactly one JSON object to stdout. Read the envelope
before using `data`; require `success == true` and an empty `errors` list, and
inspect `warnings`. Branch on stable error codes, not human prose. Do not parse
stderr text as a protocol message, and never echo raw report content into an
error.

```json
{"success": true, "run_id": "RUN_OR_NULL", "data": {}, "warnings": [], "errors": []}
```

On failure, `success` is `false`, `errors` contains entries of the form
`{"code": "STABLE_CODE", "message": "short fixed message"}`, and `data` holds
only any safe structured details allowed by the command.

Exit codes are `0` for success or a valid business result, `1` for
`INTERNAL_ERROR` (fixed short message only), `2` for `BAD_ARGUMENTS`, `3` for
`STATE_CONFLICT` or `MISSING_MATERIAL`, and `4` for `IO_ERROR`. A pending
review, `REVIEW_REQUIRED`, `INCONCLUSIVE`, or a missing branch can be a
successful business result (exit `0`); it is not confirmation and not a process
failure. `validate` reports integrity failure as exit `3` with details in
`data.errors`. Keep one writer, and save the returned `run_id` to pass
explicitly on later commands. An explicit unknown `--run` fails; it never falls
back to the latest run.

Common public options are `--project`, `--output`, and `--run` (taking a
directory, directory, and run ID respectively).
An explicit `--output DIR` is a verbatim workspace root, not a parent for a
hidden subdirectory; the default workspace is
`<project>/.report-to-crash-verify`. Explicit arguments, project then user
configuration, and mode behavior are detailed in
[`configuration.md`](configuration.md).

## Command index

| Command | Purpose and principal options |
|---|---|
| `rtc init --project DIR [--output DIR] [--mode auto|interactive] [--quality-policy dqm-v1]` | Allocate an unbound run (`fingerprint: null`) and its metadata/config/environment; update the per-project latest pointer. `--quality-policy dqm-v1` is experimental and opt-in; omitting it keeps legacy rules. |
| `rtc status` | Read-only run information and progress for the selected run. |
| `rtc import --format FORMAT (--file PATH|--stdin) [--mapping JSON_OR_@FILE]` | Snapshot one report as immutable input and normalize findings. `FORMAT` is `sarif`, `json`, `markdown`, `text`, or `natural` (alias of `text`). `--file` and `--stdin` are mutually exclusive. JSON needs pointer mappings; markdown/text need Unicode code-point range mappings; SARIF takes no `--mapping`. |
| `rtc list [--limit N] [--offset N]` | Read-only paginated finding summaries; default limit is 100. Duplicates remain visible with `duplicate_of`. |
| `rtc show FIND-###` | Read-only normalized finding, stage status, and run-relative artifact paths. |
| `rtc evidence FIND-### --file RECORD.json [--base-dir DIR]` | Validate and archive exactly one static, dynamic, limitation, or independent-review record, plus its referenced non-empty files. |
| `rtc verdict FIND-###` | Resolve only from state-pinned archives and a persisted independent review. Writes `verdict.json` only when decided; `PENDING`/`REVIEW_REQUIRED` write none. |
| `rtc resume` | Explicit recovery under the workspace lock: journal/import repair, validated orphan adoption, known-stale invalidation, and pending/ready work. It never runs a target or invents a source baseline. |
| `rtc validate` | Strictly read-only integrity validation of state, metadata, inputs, evidence, bindings, attribution, and report freshness. |
| `rtc fingerprint [show|bind|refresh]` | Read-only baseline view (`show`), explicit binding of a pristine unbound git checkout (`bind`), or local-git refresh with known-change invalidation (`refresh`). No target is run. |
| `rtc report [--include-description] [--locale en|zh-CN]` | Validate-first projection into JSON, Markdown, and offline HTML reports plus manifest. `--include-description` is an explicit caller publication-safety attestation; see [`reports.md`](reports.md). |
| `rtc attribution record|compare|adjudicate|status ...` | Record a frozen `EXECUTOR`/`BLIND` opinion, compare two current frozen opinions, append only an explicit human `ADJUDICATION`, or read derived status. |
| `rtc history import|list|bind ...` | Keep historical records isolated. Use `rtc history import --file PATH`, `rtc history list`, and `rtc history bind --record-id ID --finding-id FIND-### --basis EVIDENCE_ID` (repeat `--basis` when needed). |
| `rtc plan --profile quick|standard|deep` | Validate and store a data-only engineering plan; no build or test runs. The profile choices are `--profile quick`, `--profile standard`, and `--profile deep`. |
| `rtc execute --plan-id ID --finding-id FIND-### [--endpoint PATH] [--timeout SECONDS]` | Submit an approved plan/finding request to a trusted controller. No local execution and no fallback when the controller is unavailable. |
| `rtc cancel --plan-id ID [--endpoint PATH] [--timeout SECONDS]` | Forward a cancellation request to the trusted controller; no local execution or fallback. |

`status`, `validate`, `show`, `list`, `fingerprint show`, and `attribution
status` are read-only. `resume` is explicit recovery, not a normal step. `rtc
report` never reruns review or changes evidence/verdict bytes. Repeating `rtc
import` with identical input is idempotent; different content is
`STATE_CONFLICT`, so start a new run for a different report.

## Import readiness and mappings

`rtc import` preserves the original report bytes and normalized findings under
the run. Source version is caller-supplied context: never infer it from report
prose, a URL, or a path, and never fill it with a placeholder. A report,
source root, or required version supplied by the user wins over the current
working directory; when the report, source root, or version is missing, ask
rather than search the disk or guess.

- **JSON pointers:** each mapping element has `pointer` plus flat context or
  nested `context`. `pointer` is an RFC 6901 JSON Pointer to a **string**
  value. Missing/non-string targets become unresolved diagnostics; never repair
  them by guessing.
- **Markdown/text ranges:** each element supplies `[start, end)` as non-negative
  Unicode code-point indices into the decoded original text. `text` or
  `original_text`, when present, must equal that exact slice. They are not UTF-8
  byte offsets or JSON pointers; the host must supply exact claim ranges and
  context, not guess line numbers or CWEs.
- **SARIF:** parsed directly; no `--mapping` is accepted. This CLI has no
  caller-supplied source version option for SARIF, so those findings remain
  `PARTIAL` with `version: null` and cannot be archived as evidence until a
  version is supplied. Record the gap; do not fabricate a version or edit
  findings. Use an explicitly mapped JSON/Markdown/text input when a versioned
  review is needed.

Readiness describes whether a finding is reviewable, never whether a
vulnerability is true: `READY`, `PARTIAL`, `AMBIGUOUS`, `UNRESOLVED`. `AMBIGUOUS`
items pause for the user; `UNRESOLVED` items are retained and skipped. The
complete normalization, duplicate identity, and diagnostics rules are in
[`report-parsing.md`](report-parsing.md).

## Evidence records: compact contract

`rtc evidence FIND-### --file RECORD.json [--base-dir DIR]` accepts one strict
UTF-8 JSON object of at most 1 MiB. Common fields are `id` matching
`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, `finding_id` equal to the CLI argument,
`version` equal to the finding's source version, `provenance` (`kind` and
`source`), `refs`, and exactly one matching variant. The CLI must receive
**one record per branch**: a `static`, `dynamic`, `limitation`, or
`independent_review` record. A legacy combined static+dynamic document is
rejected.

Every declared reference—including each `log_refs` entry and each
`coverage.refs` entry at top level or nested in observations—must be an
existing, regular, **non-empty** file relative to the record directory or
`--base-dir`. Absolute paths, URLs, backslashes, traversal, encoded
separators, and symlinks are rejected. Zero-byte artifacts are rejected;
at most **128 refs**, **1 MiB per file**, and **8 MiB total** are accepted. Only
referenced files are read and copied into content-addressed blobs; manifests
and digests are pinned in state. Identical resubmission is an idempotent no-op;
changing bytes under the same record id is `STATE_CONFLICT`. Never hand-edit
archives or state; replace a branch through a new valid record.

- **`static`:** `kind: "static"` with `static.{verdict, confidence, reason,
  supporting, counter, unknown}`; verdict is one of the five final categories,
  confidence is `HIGH|MEDIUM|LOW`, and supporting/counter/unknown entries are
  `{id, kind: FACT|ASSUMPTION, statement, refs, limitations}`. Optional
  `levels`, `limitations`, and `extensions` follow
  [`static-review.md`](static-review.md). Label assumptions; never present them
  as facts.
- **`dynamic`:** `kind: "dynamic"` with observation inputs
  `collection_status` (`COMPLETED|FAILED|INTERRUPTED`), integer-or-null
  `process_exit_code`, `target_status`, boolean-or-null `covered` and `related`,
  plus CLI-recomputed `dynamic_verdict` and `evidence_conflict`. `log_refs` is
  mandatory and nonempty and each entry must name a real durable log artifact.
  `coverage` is `{level, refs}` with nonempty real artifact refs whenever
  `covered` is `true` or `false`; omit it only when `covered` is `null`
  (unknown coverage). If present with null coverage, its refs remain nonempty
  and level is `function_only`, `partial`, or `unknown`. Level must agree with
  `covered` through the coverage rule. Nested observations follow the same
  rules. The CLI never creates logs or executes tests; missing/empty logs mean
  propose a `limitation` record, not fake execution. Full shape and optional
  `crash_stack` rules are in [`dynamic-testing.md`](dynamic-testing.md).
- **`limitation`:** `kind: "limitation"` with `limitation.{branch, status,
  reason, gaps}`; `branch` is `static` or `dynamic`, `status` is
  `FAILED|SKIPPED|BLOCKED`, `reason` is nonempty, and `gaps` are unique strings.
  It marks a branch unavailable without inventing a branch verdict.
- **`independent_review`:** `kind: "independent_review"` with
  `independent_review.{role, identity, reason, gaps, context_isolation}`;
  `role` is `INDEPENDENT_REVIEWER`, `identity` and `reason` are nonempty,
  `gaps` are unique strings, and `context_isolation` is `HOST_CONFIRMED`.
  Only one valid persisted record per finding+version is accepted; a second is
  a conflict. `HOST_CONFIRMED` is the host's recorded declaration, not a tested
  isolation property; a report's claim that review happened is never counted.

Evidence archive semantics, reference validation, and branch invalidation are
authoritative in [`evidence-review.md`](evidence-review.md) and
[`verdict-rules.md`](verdict-rules.md).

## Verdict, attribution, and history

`rtc verdict FIND-###` resolves only from archived, state-pinned evidence.
A missing branch returns `PENDING`; an unresolved review, invalid evidence
reference, version mismatch, missing counter-evidence review, or conflict
returns `REVIEW_REQUIRED` (with no `verdict.json`). `REVIEW` is internal, never
a final category. At most one genuinely independent review may be archived;
calling a same-context re-check independent is forbidden. After that one review,
an unresolved trigger becomes final `INCONCLUSIVE`/`NONE` with reasons and
missing information preserved. Only `CONFIRMED` may use `STATIC_ONLY`,
`DYNAMIC_ONLY`, or `BOTH`; all other final verdicts use `NONE`. A
failed/skipped/blocked branch preserves its limitation and heads to
`INCONCLUSIVE`/`NONE`, never a false positive. The judge only proposes
`REVIEW`/gaps or final inputs; the Orchestrator runs `rtc verdict`.

Independent attribution is separate from verdict resolution. It is
append-only under the run's attribution directory, with host-derived material
dependencies; never submit a chosen dependency subset. The attribution verbs
never prompt; `record` and `adjudicate` read bounded (1 MiB), strict UTF-8 JSON
files.

- `rtc attribution record --finding FIND-### --file PATH` accepts one frozen
  `EXECUTOR` or `BLIND` opinion (`owner`, `confidence`, `private_reason`,
  optional `public_basis` and common record identity fields). The host ignores
  any submitted `dependencies` and derives the current material snapshot. A
  `COMPARISON` or `ADJUDICATION` document is rejected on this path.
- `rtc attribution compare` accepts `--executor`, `--blind`, `--id`, and
  `--actor` (plus optional `--created-at` and `--public-difference`). It
  appends a `COMPARISON` only when both frozen opinions are current for the
  same material snapshot, never edits either opinion, and defaults an omitted
  timestamp to current UTC.
- `rtc attribution adjudicate --finding FIND-### --file PATH` accepts only an
  explicit human `ADJUDICATION` draft with `id`, `actor`, UTC `created_at`,
  `decision`, `rationale`, `evidence_refs`, `comparison`, `review_refs`, and
  `supersedes` (first decision: `null`). The host derives the complete
  dependency list, validates the current comparison, and requires a later
  adjudication to name the exact current structural head. It never chooses a
  decision, fills a rationale, prompts, or auto-adjudicates.
- `rtc attribution status [--finding FIND-###]` is read-only and lock-free.
  It returns derived states in `data.findings`, with `data.human_pending`
  limited to unresolved `ATTRIBUTION_CONFLICT` findings, `data.needs_review`
  to `PENDING` or `STALE`, and `data.unresolved` to agreeing `UNDETERMINED`
  opinions, plus counts. Those are successful business results (exit `0`); a
  corrupt finding is isolated in `data.errors` without hiding valid findings.

The complete attribution contract and public projection rules are in
[`report-generation.md`](report-generation.md).

Historical records are isolated through `rtc history`. Binding is explicit in
the separate versioned `history-bindings.json`: only complete, comparable,
ordered dependencies of a finding affect verdict freshness. If a bound
dependency changes or becomes incomparable, rerun `rtc verdict`; its superseded
verdict body is archived before replacement. Malformed or dangling bindings
fail; they are never treated as empty.

## Engineering plan and controller boundary

`rtc plan --profile quick|standard|deep` validates a closed, data-only plan
against the trusted test catalog and execution config in the run workspace and
stores it under `execution/plans/`. It starts nothing and grants no approval;
missing trusted catalog/config is a `MISSING_MATERIAL` gap. It requires an
explicit existing run matching the project.

`rtc execute --plan-id ID --finding-id FIND-### [--endpoint PATH] [--timeout
SECONDS]` and `rtc cancel --plan-id ID [--endpoint PATH] [--timeout SECONDS]`
are controller requests only. This repository has no deployed trusted service,
so an absent/unreachable endpoint yields a structured `UNAVAILABLE` result
(for example error code `CONTROLLER_UNAVAILABLE`). Never report such a request
as executed, never infer success, and never fall back to local execution.
There is no local execution or controller shipped in this portable Skill.

## Recovery and validation

`rtc validate` checks state/version/identity, metadata across mirrors,
configuration/environment, imports, findings, evidence manifests and blobs,
archive references, verdicts, attribution, and report freshness. It is
read-only and never auto-repairs. `rtc resume` is the explicit recovery path
after interruption: it normalizes interrupted stages, repairs journaled
imports, validates orphan adoption, retracts known-stale dependent state, and
reports pending/ready work. It never executes external commands or fabricates a
baseline. Recovery semantics are in
[`report-generation.md`](report-generation.md); failure interpretation is in
[`troubleshooting.md`](troubleshooting.md).
