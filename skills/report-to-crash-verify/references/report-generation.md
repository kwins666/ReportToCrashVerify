# Report generation, validation, and publication

Load this reference after verdicts are recorded. Reports are deterministic,
allowlisted views of recorded state—not a place to infer a new verdict. Use
the `rtc` CLI located from the install manifest as described in `SKILL.md`.

## Run layout

The CLI owns its run workspace; do not hand-write these files to bypass
validation. Default workspace is `<project>/.report-to-crash-verify/` (or the
verbatim `--output DIR` root), with per-project `latest.json`, configuration
layers, and:

```text
runs/<run-id>/input/                    original report (+ canonical mapping)
runs/<run-id>/import.json               versioned import record/digests
runs/<run-id>/import_result.json        diagnostics/unresolved candidates
runs/<run-id>/metadata.json             run/project/version/config metadata
runs/<run-id>/manifest.json             run metadata
runs/<run-id>/config.yaml               immutable effective config snapshot
runs/<run-id>/environment.json          safe static environment record
runs/<run-id>/state.json                authoritative atomic checkpoint
runs/<run-id>/findings/FIND-###/finding.json
runs/<run-id>/evidence/<record-id>/{record.json,manifest.json,blobs/<sha256>}
runs/<run-id>/findings/FIND-###/verdict.json          trusted final only
runs/<run-id>/findings/FIND-###/history/verdict-<sha256>.json  retracted
runs/<run-id>/reports/summary.json
runs/<run-id>/reports/summary.md
runs/<run-id>/reports/summary.html
runs/<run-id>/reports/manifest.json
```

`init` creates metadata/config/environment/state; import, evidence, verdict,
report and recovery write validated versioned artifacts and commit state
atomically last. Versions: report version/manifest `1`, state schema `1`,
fingerprint `1`, policy config `1`, budget ledger `1`, scheduler retry ledger
`1`; schemas are JSON Schema Draft 2020-12. Never mix evidence versions in a
report; replacement, invalidation, or recovery archives old pins in history
and resets dependent stages/verdict/report.

## Lifecycle: validate, recover, fingerprint, report

```bash
"$RTC_PY" "$RTC_ENTRY" validate --project "$PROJECT" --run "$RUN"
"$RTC_PY" "$RTC_ENTRY" resume   --project "$PROJECT" --run "$RUN"
"$RTC_PY" "$RTC_ENTRY" fingerprint show    --project "$PROJECT" --run "$RUN"
"$RTC_PY" "$RTC_ENTRY" fingerprint bind    --project "$PROJECT" --run "$RUN"
"$RTC_PY" "$RTC_ENTRY" fingerprint refresh --project "$PROJECT" --run "$RUN"
"$RTC_PY" "$RTC_ENTRY" report   --project "$PROJECT" --run "$RUN" [--include-description]
```

- **`validate`** is strictly read-only (no caches/writes). It returns
  `{run_id, valid, checks, errors, counts, readiness}`. It checks state
  schema/version/identity, metadata/manifest/config/environment agreement,
  import snapshots/mapping/diagnostics/findings and digests, evidence archive
  canonical record/manifest/blob digests and state pins, reference containment
  and regular non-empty files, verdict schema plus `verdict_sha256`, evidence
  and review ids/version bindings (recomputing the final document), and report
  artifact digests/freshness against a fresh projection. Each error has stable
  `code`, `message`, `check`, `finding_id`, `stage`, `record_id`, and
  run-relative `path` where applicable. Integrity failure is exit `3`,
  `success: false`, with details in `data.errors`; it never auto-repairs.
- **`resume`** is the explicit recovery command under the workspace lock. It
  converts `RUNNING` stages to `INTERRUPTED` via `state.recover`, repairs a
  journaled interrupted import, adopts validated orphan evidence/verdict/
  report artifacts only when their recorded baseline exactly matches current
  state and target stage is pristine, sweeps only owner-marker-verified
  staging directories, refreshes a stale bound baseline before adoption,
  resets only a branch whose current archive was lost (recording an explicit
  `lost_evidence` tombstone), retracts stale verdicts/reports, and reports
  `recovered`, `repairs`, `pending`, `ready`, `changed`, `valid`, `errors`,
  `warnings`, `readiness`. A second call is deterministic/idempotent with the
  same pending list. It never executes external commands or fabricates a
  source/build fingerprint.
- **`fingerprint`** is optional. `show` is read-only and returns
  `fingerprint_mode` (`unbound`/`bound`/`invalid`), stored `fingerprint`,
  freshly collected `current`, `matches`, `stale`. `bind` writes a real
  baseline only into a pristine unbound git checkout. `refresh` re-collects
  local git metadata/diff and, only when known different, invalidates stale
  stages (history retained), retracts the stale verdict body, and resets
  report; unknown inputs never invalidate. No target is run.
- **Trust distinction:** unbound (`fingerprint: null`) content-addressed
  archive/pin verification authenticates evidence content and can complete
  verdict/report, but does not prove source freshness. A bound run is
  re-collected by `validate`, which reports `STATE_BASELINE_STALE` on
  difference; `report` refuses stale bound runs; `resume` refreshes the
  baseline and invalidates stale dependent state. Disclose the mode; never
  describe an unbound review as fresh or reusable across source changes.
- **`report`** is validate-first. Any non-report integrity error refuses
  export. It projects trusted state into complete public rows, renders JSON,
  Markdown and self-contained offline HTML from that same payload, writes
  `reports/summary.{json,md,html}` and `reports/manifest.json` atomically,
  then checkpoints each trusted finding's `report` stage and saves state once.
  Failure rolls back report bytes and state. Repeating `report` with unchanged
  inputs is idempotent (`changed: false`, `state_changed: false`, no stage
  updates) and never changes static/dynamic/judge evidence versions, verdict
  bytes, imports, or findings; render-only repeats never rerun review. The
  manifest records `include_description`; validation recomputes the same
  projection. A report can be regenerated after invalidation as truthful
  incomplete rows; a bound stale run is refused.

## Report output contract

`rtc report` returns data including `run_id`, `report_version`, `complete`,
`incomplete`, `row_count`, `row_ids`, `summary`, `verdict_distribution`,
`confirmation_types`, `rows_sha256`, `judge_verdict_sha256`, `artifacts`,
`manifest_ref`/`manifest_sha256`, `changed`, `state_changed`, `stage_updates`,
`pending`, `ready`. `reports/summary.json` is the canonical UTF-8 envelope with
exact top-level keys `summary`, `rows`, and optional `metadata`; summary keys
are exactly `total_records`, `unique_primaries`, `duplicates`, `incomplete`,
`verdict_distribution` (five final categories), and `confirmation_types`
(`STATIC_ONLY`, `DYNAMIC_ONLY`, `BOTH`, `NONE`). Only unique primaries count
in verdict distribution and `incomplete`; duplicate rows' own verdicts are
ignored. Invariants:
`total_records == unique_primaries + duplicates` and
`unique_primaries == sum(verdict_distribution.values()) + incomplete`.
`REVIEW`/pending/invalid values are never final categories; a finding without
a trusted final verdict is a truthful incomplete row with the
`final_verdict`/`confirmation_type` columns absent, never a false `CONFIRMED`.
A trusted verdict is projected exactly `verdict -> final_verdict`,
`basis -> confirmation_type`; `basis` is never a fallback for counts/filter.

Public rows are an allowlist, not the full finding/evidence object: `id`,
`title`, `type`, `cwe`, `severity`, `rule_id`, `version`, `readiness`,
`duplicate_of`, allowlisted location fields, `source`, `source_ref`, stage
statuses, static/dynamic verdicts, trusted verdict projection, evidence refs/
record ids, review record ids, `verdict_ref`, `verdict_sha256`, and (only with
`--include-description`) an explicitly caller-vetted `description`. The sole
raw-log exception is the optional structured `crash_stack` field, projected
only on a row with a current trusted final `CONFIRMED` verdict. It is copied
from that verdict's bound, resolved primary dynamic evidence archive (current
and valid); history, control observations, incomplete rows, and non-`CONFIRMED`
verdicts never project it. The field contains `sanitizer` (an allowlisted
standard sanitizer family), exact single-line `error_text` and `summary_text`,
`head_frames`, `tail_frames`, `total_frames`, `omitted_frames`,
`source_log_ref` (also listed in `dynamic.log_refs`), and ordered
`source_spans` for `error`, `head`, optional `tail`, and `summary`. Up to 20
total frames show all frames in `head_frames`; 21–30 show 20 head frames and
the remaining frames in `tail_frames` with `omitted_frames: 0`; more than 30
show 20 head frames and the last 10 tail frames, with the remainder in
`omitted_frames` (249 frames therefore becomes 20 head, 10 tail, 219 omitted).
Selected text is capped at 16 KiB UTF-8. `rtc evidence` verifies every selected
string against its exact 1-based inclusive source lines, the source artifact,
consecutive frame numbers, and the frame counts; archive reload/validation
repeats that check and rejects a present-but-invalid excerpt. A missing field
is legal for old records or runs without an accepted sanitizer excerpt and is
never a negative verdict. Report code never scans or parses a log to find or
derive the field; it only formats the validated structured value already in
the public row. All other raw report text, `original_text`, logs, evidence
prose, unknown fields, and imported snapshots are never embedded. Evidence is
otherwise referenced by archive refs and record ids only. Missing/null/empty
fields display as `missing`.

Markdown escapes HTML/Markdown/block markers/autolinks and neutralizes newlines
so untrusted text stays inline/data. HTML is one offline template-rendered
document with inline CSS and local JavaScript, no CDN/font/image/network
endpoints; untrusted values use text nodes. Its chart/counts are computed once
from complete rows: verdict bars count unique primaries, `Incomplete` is a
separate unique-primary bucket, `Duplicates` a separate record count. The
local filter/search/sort/detail/reset/export UI operates on already-rendered
complete rows; export keeps the original full summary plus an explicit
`subset` description and appends missing duplicate primaries. Never pass a
filtered subset back into the renderer.

## Redaction is the caller's responsibility

`rtc report` and `report.render` are presentation, not secret sanitizers.
Default report omits descriptions and prose, but **titles, source paths,
locations, and reference strings still come from report/review input and must
be safe to publish before invoking the CLI**. `--include-description` is an
explicit caller attestation that description text is already redacted; it does
not sanitize, scan, or strip secrets. Do not put raw logs or credentials in
any input field projected to rows, except that the reviewer proposing a
`crash_stack` excerpt must choose exact source lines and attest that this
reviewed excerpt is publication-safe (no credentials, personal data, or
unwanted host paths). Validation proves source-line/count provenance, not
redaction, and HTML/Markdown escaping at render time is not sanitization. The
raw-log-key guard replaces known raw-log-like mapping keys at any depth with
`[redacted raw log]` only by key-name detection; `output`/`outputs`,
`log_ref`/`log_refs`, `source_ref`, `evidence_refs`, `trace_ref`, and all free
text are retained as supplied. Internal evidence archives may retain needed
traceability under workspace access controls; never copy other unredacted raw
logs into public rows/exports. The browser export is not a redaction step.

Template, CSS, or report-contract changes can make existing generated report
artifacts stale. `rtc report` is the intended upgrade path: it validates the
run and regenerates the complete JSON, Markdown, HTML, and any localized report
set from current trusted state; do not hand-edit report artifacts or bypass
freshness validation.

## Final consistency and acceptance honesty

Before publishing, check all three outputs derive from the same rows and
counts, duplicate references resolve in the full list, every conclusion cites
recorded archived evidence, every execution claim has durable log refs,
conflicts/limitations/unresolved/ambiguous items are visible, and no evidence
version was mixed. Report run limitations (for example no live fuzz/build
executor, unbound freshness) rather than presenting missing work as complete.
The HTML UI is statically tested only in this revision; a manual browser
acceptance run is **NOT_RUN / not recorded**. Do not claim browser
verification. Synthetic pilots and their automated scorer are not an
independent blind-agent run, a fresh-session human acceptance, or a real
target result.
