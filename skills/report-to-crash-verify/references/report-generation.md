# Report generation, validation, and publication

Load this reference after verdicts are recorded. Reports are deterministic,
allowlisted views of recorded state—not a place to infer a new verdict. Use
the portable launcher described in `SKILL.md`.

In the examples below, set `RTC="/absolute/path/to/report-to-crash-verify/bin/rtc"`
and invoke `"$RTC"`; do not use a system `rtc` or legacy install manifest.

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
runs/<run-id>/attribution/<finding-id>/<record-id>.json  immutable opinion/comparison/adjudication
runs/<run-id>/attribution/<finding-id>/index.json  authoritative sorted record index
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
"$RTC" validate --project "$PROJECT" --run "$RUN"
"$RTC" resume   --project "$PROJECT" --run "$RUN"
"$RTC" fingerprint show    --project "$PROJECT" --run "$RUN"
"$RTC" fingerprint bind    --project "$PROJECT" --run "$RUN"
"$RTC" fingerprint refresh --project "$PROJECT" --run "$RUN"
"$RTC" report   --project "$PROJECT" --run "$RUN" [--include-description]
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

## Attribution review inputs and derived status

Attribution review is separate from verdict resolution and never rewrites
evidence archives or `verdict.json`. The host exposes only
`attribution_store.blind_bundle` (or its canonical bytes/digest from
`blind_bundle_bytes` / `blind_bundle_sha256`) to an actually isolated blind
reviewer context. Anonymous `finding_id`, evidence, reference, entry and
provenance tokens replace original identifiers. The reverse
`attribution_store.blind_mapping(...)` or
`blind_bundle_record(...).mapping` is host-only and must never be included in
the bundle or shown to that reviewer. The bundle carries only allowlisted
objective finding fields and `static`/`dynamic` evidence; material-map entries
for review/limitation archives are anonymous ids plus digests without their
content. Even objective free text can name the subject or reveal a conclusion:
if context isolation is not enforced or material leaks, keep the item
`PENDING` and do not claim a blind review. A role brief or prompt alone is not
isolation.

The exact dependency snapshot is one sorted map of run-relative path ->
SHA-256 of exact file bytes for the finding's
`findings/<finding-id>/finding.json`, every currently stored
`evidence/<record-id>/{record.json,manifest.json}` for that finding (including
state-pinned archives), and its current
`findings/<finding-id>/verdict.json` when present. It excludes `state.json`,
reports, historical verdict files, log blobs/other refs, attribution records
and other findings. Missing pinned material, unreadable/malformed archives, or
invalid materials fail closed. The host ignores any submitted
`dependencies` and derives this complete map; a submitter cannot choose a
subset.

Attribution records are immutable and append-only under
`runs/<run-id>/attribution/<finding-id>/`; the authoritative sorted
`index.json` (`{version: 1, records: [{id, kind, sha256}]}`) is atomically
replaced and fsynced after each accepted append. Identical retry is
idempotent; different bytes under one id are `STATE_CONFLICT`. Record kinds are
`EXECUTOR`, `BLIND`, `COMPARISON`, `ADJUDICATION`; review state is always
derived. A first adjudication has `supersedes: null`; a later one must name
the exact current structural chain head `{id, sha256}`. The unique head comes
from those links, never timestamps. A changed material map or invalid bound
opinion/comparison makes an older adjudication `STALE`, with no fallback to a
previous decision; a deleted indexed record is also `STALE`, while a corrupt
index fails closed. No extra signature or interactive prompt is added;
`status` and `report` never write attribution records or auto-adjudicate.

`rtc attribution status` is read-only and returns `data.findings` in numeric
order plus aggregate lists/counts. `human_pending` contains only unresolved
`ATTRIBUTION_CONFLICT` findings (differing owners, including one
`UNDETERMINED`); those conflicts stay pending for explicit human adjudication
and are successful business results (exit `0`), not process failures.
`needs_review` contains only `PENDING`/`STALE` findings; `unresolved` contains
only agreeing `UNDETERMINED` opinions. `AGREED` and `ADJUDICATED` are in none
of those buckets; an `ADJUDICATED` status exposes the explicit human
`decision` as `current_owner` (possibly `UNDETERMINED`). A corrupt finding is
isolated in `data.errors` while valid findings stay in `data.findings`.
The [CLI reference](commands.md) and [configuration reference](configuration.md)
describe `record`, `compare`, `adjudicate` and `status` usage; this package does
not include repository-level user guides.

When a finding has attribution storage, its public `attribution` row contains
exactly `review_state`, `current_owner`, `confidence`, `public_basis`,
`public_difference`, `disagreement_fields`, `human_pending`, `needs_review`,
`unresolved`, and `stale_reason_codes`. Public text is single-line and at most
512 UTF-8 bytes; missing text stays `null` with no private fallback. Conflict,
pending and stale states hide current owner/confidence/basis; pending/stale
also hide public difference and disagreement fields; only safe stale reason
codes survive. Record ids/digests, actors, `private_reason`, raw dependencies,
comparison/adjudication refs, history and raw record objects never enter the
row. Findings without attribution storage omit the field. Attribution changes
can change `rows_sha256` and make existing reports stale; `rtc report`
regenerates the complete report/localized set without writing records. A
draft `rationale` becomes public basis when its adjudication is current and
`public_difference` may be shown for current non-pending/non-stale statuses;
treat both as publication text.

RTC never invokes a symbolizer, reads debug information, rebuilds a binary, or
infers source locations. Host-side preparation may use the reviewed
`source_annotations` producer (`scripts/symbolize_crash_stack.py`) with
explicit raw-log, module, debug-binary and source-prefix inputs; the archive
validator checks only recorded structure, raw-line provenance, address-token
matching and the pinned symbolization artifact. Never claim a stack-frame to
source-line mapping unless it was actually resolved and annotated; unresolved
frames stay raw and are never guessed from addresses, binaries, debug data, or
report prose.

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
`--include-description`) an explicitly caller-vetted `description`, and the
optional bounded `attribution` summary when attribution storage exists (exact
allowlist above). The sole raw-log exception is the optional structured
`crash_stack` field, projected only on a row with a current trusted final
`CONFIRMED` verdict. It is copied from that verdict's bound, resolved primary
dynamic evidence archive (current and valid); history, control observations,
incomplete rows, and non-`CONFIRMED` verdicts never project it.

The optional structured `crash_stack` field is copied only from the current
trusted final `CONFIRMED` verdict's bound, resolved primary dynamic evidence
archive. History, control observations, incomplete rows, and non-`CONFIRMED`
verdicts never project it. A missing field is legal for old records or runs
without an accepted sanitizer excerpt and is never a negative verdict.

Two archive layouts are recognized and never rewritten across layouts:

- **Legacy (no `layout` key):** original 20-head/10-tail archive rule. Raw
  spans/fields are validated as before; the public compatibility view is
  still `layout: "head20-v1"` (first up to 20 head frames, empty tail,
  remaining frames counted as omitted). Existing archives are not migrated.
- **New `layout: "head10-tail10-v1"`:** shows at most the first 10 and last 10
  frames (20 displayed frames). Totals up to 10 keep all in head; 11–20 show
  the first 10 plus the remaining tail; more than 20 show 10 head and 10 tail
  with the middle omitted. The required `error_type` names the issue (for
  example `stack-overflow`) and must occur in `error_text` or `summary_text`.
  `source_annotations` contains reviewed resolved positions only for visible
  frames, with `{frame_number, module, offset, function, path, line}`;
  `symbolization` pins `{tool, tool_version, binary_sha256, source_prefix,
  output_ref}`. `output_ref` is listed in `dynamic.log_refs` and names a JSON
  artifact whose frames equal `source_annotations`. Visible raw frames may be
  annotated only when their exact `(<module>+0x<offset>)` token matches;
  omitted and unresolved frames are never annotated or guessed. The public
  row for this layout is marked `layout: "head10-tail10-public-v1"`, keeps
  both head and tail frames, issue type, source annotations and symbolization
  metadata, and is not accepted as writable evidence. Reports display the
  reviewed annotations as an appended `  ->  function (path:line)` suffix on
  the raw frame and show `<sanitizer>: <error_type>` as the issue type.
  The legacy layout never gains these fields or annotations.

Selected excerpt text is capped at 16 KiB UTF-8. `rtc evidence`, archive
reload and validation verify every selected raw string against its exact
1-based inclusive source lines, the archived source log, consecutive frame
numbers, counts, annotation address tokens and agreement between
`source_annotations` and the archived symbolization JSON. A present-but-invalid
excerpt is rejected and never silently shortened or corrected. Reports never
scan or parse a log, run `addr2line`, inspect a binary, or derive missing
positions from prose or addresses. The symbolization artifact records binary
SHA-256 and tool/version; audit of the actual debug binary remains with the
build artifacts, not inside the report. All other raw report text,
`original_text`, logs, evidence prose, unknown fields and imported snapshots
are never embedded. Evidence is otherwise referenced by archive refs and
record ids only. Missing/null/empty fields display as `missing`.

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
An adjudication draft's `rationale` becomes public basis when current, and
`public_difference` may be shown for current non-pending/non-stale statuses;
both are caller-written publication text, not sanitized by the CLI.

Template, CSS, or report-contract changes can make existing generated report
artifacts stale. `rtc report` is the intended upgrade path: it validates the
run and regenerates the complete JSON, Markdown, HTML, and any localized report
set from current trusted state; do not hand-edit report artifacts or bypass
freshness validation. Attribution changes can also change derived rows and
`rows_sha256`, making old reports stale; regeneration never writes attribution
records, rewrites adjudications, or changes verdict/evidence bytes.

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
target result. Attribution and report-view regression tests use synthetic
records/fixtures only, not real vulnerability evidence, and the automated
suite launches no browser. No browser automation or manual browser acceptance
is claimed here.
