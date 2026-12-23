# Usage guide — v0.2 offline CLI, Skill, and low-level APIs

For the v0.3 development checkpoint, read [v0.3 acceptance status](acceptance-v0.3.md).
The new offline commands are:

- `rtc plan --profile quick|standard|deep --run ID` — a data-only plan; missing
  trusted catalog/config returns `MISSING_MATERIAL` with `data.gaps`.
- `rtc execute --plan-id ID --finding-id FIND-### --run ID --endpoint PATH` and
  `rtc cancel ...` — closed request through a controller endpoint; absent or
  unreachable controller is a structured unavailable result (never a local run).
- `rtc history import --file PATH --run ID`, `rtc history list --run ID`, and
  `rtc history bind --record-id ID --finding-id FIND-### --basis EVIDENCE_ID
  --run ID` (repeat `--basis` as needed) — isolated historical record index and
  an explicit versioned Finding-to-history binding. History never creates a
  current dynamic result; only bound, complete, comparable dependencies stale
  that Finding's verdict. Malformed or dangling bindings are errors.
- `rtc report --locale zh-CN --run ID` — adds `reports/summary.zh-CN.html` and
  `reports/findings/<id>.html` with digest entries in `reports/manifest.json`.
- `rtc attribution record|compare|adjudicate|status` — appends immutable
  attribution opinions/comparisons/explicit adjudications, or reads derived
  review status and pending counts. See
  [Attribution review records and status](#attribution-review-records-and-status).

These interfaces do **not** mean a controller or Docker isolation is deployed;
the default mode remains offline and real execution is NOT_RUN without an
explicitly configured controller. A manual, same-user
[development controller](local-controller.md) can serve these Unix-socket
commands on a dedicated namespaced Docker profile; it is not a production
trust boundary. `rtc execute`/`cancel` also accept `--timeout SECONDS` (0–300)
for slow real jobs; timeout/disconnect returns an unknown result, not an
execution failure or automatic retry.

This guide describes the **v0.2 offline review slice**. The host Skill
orchestrates through the `rtc.py` CLI, which validates imports, archives
already-authorized evidence, resolves conservative verdicts, tracks resumable
run state, validates/recovers, and renders JSON/Markdown/HTML reports. The
lower-level Python modules remain documented here for maintainers/tests and
for the deterministic rules the CLI delegates to. Nothing in this guide runs
a build, target, fuzzer, Agent, browser, or network service; there is no live
test/fuzz executor or Agent launcher.

Implemented v0.2 components: `init`, `status`, `import`, `list`, `show`,
`evidence`, `verdict`, `fingerprint [show|bind|refresh]`, `resume`, `validate`,
`report`; installed/local Skill references; isolated DSH installer/doctor/
uninstall; and the deterministic synthetic pilot with independent scorer.
See the [curl acceptance record](acceptance-v0.2-curl.md) for one real dev
install and non-blind fresh-session review. Independent blind-agent testing,
manual browser acceptance and target execution remain **NOT_RUN**.

The only non-standard dependencies are the pinned `jsonschema` and `PyYAML`
entries in `requirements.txt`. For low-level Python API examples only, set:

```bash
export PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts"
```

The CLI adds its own scripts directory to `sys.path`; it does not need
`PYTHONPATH`, a repository cwd, or a checkout `.venv`.

## 0. v0.2 CLI, installation, and lifecycle

### Locating and invoking the installed CLI

The Skill reads `~/.report-to-crash-verify/install.json` written by
`install.sh`: `runtime.python` is the isolated interpreter and `skill_path`
the installed skill directory, whose entry is `<skill_path>/scripts/rtc.py`.
Invoke it from any cwd with explicit project/run paths:

```bash
MANIFEST="$HOME/.report-to-crash-verify/install.json"
RTC_PY=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["runtime"]["python"])' "$MANIFEST")
RTC_ENTRY=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["skill_path"] + "/scripts/rtc.py")' "$MANIFEST")
"$RTC_PY" "$RTC_ENTRY" status --project /absolute/project
```

Do not assume cwd is the skill repository. If the manifest is absent, ask the
user where the installed skill/runtime is or install with authorization; do
not guess a system interpreter. Development from a checkout may deliberately
use the checkout `.venv/bin/python` and
`skills/report-to-crash-verify/scripts/rtc.py`.

### Installation commands and HOME warning

```bash
./install.sh --platform dsh --dev    # development: symlink whole skill directory
./install.sh --platform dsh          # formal: atomic copy of skill directory
./install.sh --doctor [--json]       # read-only checks; nonzero exit when unhealthy
./uninstall.sh --platform dsh        # remove only manifest-owned paths
```

**HOME warning:** defaults mutate the real `$HOME`
(`~/.report-to-crash-verify/` and the DSH user skill target). Do not run
against real HOME/DSH without explicit user authorization. For sandbox tests
or exercises pass `--home DIR` plus `--platform-dir DIR` under a fresh temp
directory and a controlled `PATH`; tests use fake backend tools and fake host
metadata there. The authorized manual installation was separate.

- Owned layout under `<home>/.report-to-crash-verify/`: `install.json`
  ownership manifest, `install.lock`, `runtime/.venv/` isolated runtime, and
  `config/` preserved user config. Dev mode records a symlink to the checkout
  skill; formal mode installs a symlink-free copy atomically. Upgrades stage
  then swap with rollback; unknown/modified targets are not overwritten.
- Runtime backend is **`uv` when found on PATH, otherwise `venv + pip`**. If
  `uv` is found but its venv/pip step fails, the installer surfaces the raw
  error and stops; it does **not** fall back to `venv + pip` and never modifies
  a system Python. Real dependency installation needs network access and
  explicit authorization; only pinned requirements are accepted.
- Verified host is DSH **`0.3.0-rc.4`** (`@deepseek-ai/dsh`), official
  user-skill directory `<dshHome>/skills/report-to-crash-verify` (default
  `~/.dsh/skills/report-to-crash-verify`). Profile discovery overrides or
  unverified hosts/versions fail closed. Claude Code and Codex are not
  claimed compatible.
- `--doctor` reads files/runtime metadata only; it never launches DSH. Even a
  healthy result reports `host_loaded` as `not_verified`: files available is
  not proof a running DSH session loaded the Skill.
- `uninstall.sh` removes only paths owned and unmodified per the manifest;
  user config and project run histories are preserved.

### Process contract, exit codes, and common options

Every invocation writes exactly one JSON object to stdout:

```json
{"success": true, "run_id": "RUN_OR_NULL", "data": {}, "warnings": [], "errors": [{"code": "STABLE_CODE", "message": "short fixed message"}]}
```

`success` is true iff `errors` is empty. Parse this envelope rather than
assuming exit 0 means a final verdict; pending business states are exit 0.
Exit codes and stable error codes:

- `0` success or business result (`PENDING`, `REVIEW_REQUIRED`);
- `1` unexpected internal failure (`INTERNAL_ERROR`, fixed short message,
  never exception detail/paths/raw input);
- `2` invalid arguments/input (`BAD_ARGUMENTS`);
- `3` state conflict or missing material (`STATE_CONFLICT`,
  `MISSING_MATERIAL`; also `validate`/`validate`-failed recovery integrity);
- `4` filesystem I/O failure (`IO_ERROR`).

Public options: `--project DIR` (explicit source/project root),
`--output DIR` (alternative workspace root used verbatim, not followed by a
nested hidden directory), and `--run ID` (explicit run; a missing/wrong-project
ID fails and never falls back to latest). Default workspace is
`<project>/.report-to-crash-verify/`, holding optional project `config.yaml`,
per-project `latest.json`, and `runs/<run-id>/`. Several projects may share
one output root; canonical project identity isolates runs/pointers. Keep one
writer. Config precedence is explicit argument → project config → user
config (`~/.report-to-crash-verify/config/config.yaml`) → built-in; config
only holds preferences (`version`, `mode`, `budgets`, `retries`) and cannot
grant permissions or inject commands.

### Command examples

```bash
P=/absolute/project
E="skills/report-to-crash-verify/scripts/rtc.py"   # or installed manifest paths
PY=.venv/bin/python                                # or manifest runtime.python

"$PY" "$E" init --project "$P" --mode auto
# -> data.run_id, data.run_dir; pass --run "$RUN" explicitly below

"$PY" "$E" import --project "$P" --run "$RUN" --format json \
  --file report.json --mapping @json.mapping.json
"$PY" "$E" import --project "$P" --run "$RUN" --format markdown \
  --file report.md --mapping @markdown.mapping.json
"$PY" "$E" import --project "$P" --run "$RUN" --format text \
  --file report.txt --mapping @text.mapping.json
"$PY" "$E" import --project "$P" --run "$RUN" --format sarif --file report.sarif

"$PY" "$E" list --project "$P" --run "$RUN" --limit 100 --offset 0
"$PY" "$E" show FIND-001 --project "$P" --run "$RUN"
"$PY" "$E" status --project "$P" --run "$RUN"

"$PY" "$E" evidence FIND-001 --project "$P" --run "$RUN" --file static/record.json
"$PY" "$E" evidence FIND-001 --project "$P" --run "$RUN" --file dynamic/record.json
"$PY" "$E" verdict FIND-001 --project "$P" --run "$RUN"

"$PY" "$E" fingerprint show --project "$P" --run "$RUN"
"$PY" "$E" validate --project "$P" --run "$RUN"
"$PY" "$E" resume --project "$P" --run "$RUN"
"$PY" "$E" report --project "$P" --run "$RUN"
"$PY" "$E" report --project "$P" --run "$RUN" --include-description
```

### Input priority, modes, and parsing/mapping

- Explicit user report/source paths take priority over cwd; pasted report
  text is used only if no explicit file exists. Missing inputs are asked for,
  never found by disk-wide search. Explicit source root wins over cwd.
- Default mode is `auto`; `interactive` asks before parsing, review,
  execution and verdict. `init --mode AUTO|INTERACTIVE` records preference.
  The CLI has no prompt loop; the host enforces questions. Both modes proceed
  only through already-authorized offline actions and still stop on missing
  authorization, ambiguity, conflicts or out-of-scope operations. Host
  execution is forbidden by default in both modes.
- Import formats and limits: `sarif`, `json`, `markdown`, `text` (`natural`
  alias), `--file` or `--stdin` (mutually exclusive; Skill prefers an explicit
  file). Reports/mappings are at most 1 MiB, strict UTF-8, non-finite JSON
  rejected. `sarif` rejects `--mapping`; JSON requires mapping elements
  `{"pointer": "/issues/0/description", ...flat context}` or
  `{"pointer": ..., "context": {...}}`, where pointer is RFC 6901 to a
  **string** target. Markdown/text require
  `{"start": 10, "end": 42, ...context}` where `start`/`end` are integer
  Unicode **code-point** offsets into decoded original text covering
  `[start, end)` (not UTF-8 bytes, not JSON pointers); optional `text` and
  `original_text` must equal the original slice or import fails. The host
  extracts claims/ranges/context; no prose parsing or line guessing.
- `import` snapshots input/mapping/diagnostics/findings and is idempotent for
  identical bytes; a different report against an already-imported run is
  `STATE_CONFLICT` (initialize a new run). Readiness `READY|PARTIAL|AMBIGUOUS|
  UNRESOLVED` describes information quality, not truth. `AMBIGUOUS` pauses
  with candidates; `UNRESOLVED` findings/diagnostics are kept/skipped, never
  reviewed. Exact text + complete identity duplicates get `duplicate_of` to
  the primary and are not recounted. **Known limitation:** SARIF findings
  have no caller-supplied source version in this CLI, so they remain
  `PARTIAL` with `version: null` and cannot be archived via `evidence` until a
  version is supplied; do not fabricate one.

### Evidence JSON shapes and verdicts

`rtc evidence FIND-### --file RECORD.json [--base-dir DIR]` validates and
archives **exactly one record per branch**; the legacy schema still accepts a
combined static+dynamic document but the CLI rejects it as `BAD_ARGUMENTS`.
Common required fields: `id`, `finding_id` (must equal CLI argument), `version`
(must equal the finding's source version string), `provenance {kind,source}`,
`refs`; optional `extensions`. `kind` and exactly one variant must agree:

- `static`: `{"kind":"static", "static":{"verdict":"CONFIRMED|LIKELY_TRUE|
  INCONCLUSIVE|LIKELY_FALSE|FALSE_POSITIVE","confidence":"HIGH|MEDIUM|LOW",
  "reason":"...", "supporting":[{"id":"...","kind":"FACT|ASSUMPTION",
  "statement":"...","refs":["notes.txt"],"limitations":[]}],
  "counter":[], "unknown":[]}}` plus optional `levels`, `limitations`,
  `extensions`.
- `dynamic`: `{"kind":"dynamic", "dynamic":{"collection_status":
  "COMPLETED|FAILED|INTERRUPTED","process_exit_code":0,"target_status":
  "COMPLETED","covered":true,"related":true,"dynamic_verdict":"REPRODUCED",
  "evidence_conflict":false,"coverage":{"level":"full","refs":["run.log"]},
  "log_refs":["run.log"],"duration_ms":25,"stop_reason":"completed"}}`.
  The CLI recomputes `record_observation` from the five input fields and
  rejects verdict/conflict/coverage mismatches. `log_refs` is mandatory and
  nonempty and must name real durable log files from an approved service.
  `coverage` is `{level, refs}` with nonempty artifact `refs`: required
  whenever `covered` is `true` or `false`, optional only when `covered` is
  `null` (unknown coverage); its `level` must agree with `covered`. All
  declared top-level, log, coverage, and nested refs are resolved to copied
  non-empty regular artifacts; zero-byte artifacts are rejected. This CLI
  never executes tests.
- `limitation`: `{"kind":"limitation", "limitation":{"branch":"static|dynamic",
  "status":"FAILED|SKIPPED|BLOCKED","reason":"nonblank","gaps":["..."]}}`.
  Marks a branch unavailable, never invents its verdict; final stays
  `INCONCLUSIVE`/`NONE` with status + nonblank limitation.
- `independent_review`: `{"kind":"independent_review",
  "independent_review":{"role":"INDEPENDENT_REVIEWER","identity":"...",
  "reason":"...","gaps":["..."],"context_isolation":"HOST_CONFIRMED"}}`.
  Only one fully valid persisted review per finding+version counts/accepted;
  a second is `STATE_CONFLICT`. `HOST_CONFIRMED` is only the invoking host's
  declaration—the CLI cannot test context isolation. Report claims of review
  never count.

Refs must name existing regular non-empty files relative to the record's
directory or explicit `--base-dir`: absolute paths, URL/schemes, backslashes,
traversal, encoded separators, symlinks and non-regular files are rejected.
Zero-byte artifacts are rejected for every evidence kind and for every
declared ref, including `dynamic.log_refs`, coverage refs, and nested
observation refs. Limits: 1 MiB per record/artifact, 128 unique refs, 8 MiB
total. Only named files are read; all of them are copied into
content-addressed blobs with digests in `manifest.json`. Archive
re-validation rejects manifests or blobs carrying zero-byte artifacts.
Identical resubmission is an idempotent no-op; changed bytes under the same id
is `STATE_CONFLICT`. Replacing a branch archives old pins in history and
retracts stale verdict/report state.

`rtc verdict FIND-###` reads state-pinned archives (never directory listings
or report prose), validates refs/digests/versions, counts persisted valid
independent reviews and delegates to `scheduler.final_decision`. `status:
PENDING` (missing branch) or `status: REVIEW_REQUIRED` (`verdict: REVIEW`,
`basis: NONE`, `review_required: true`, `persisted: false`, `reviews: 0`) is a
successful business result (exit `0`) and writes **no** `verdict.json`; a
stale final body is retracted to `history/verdict-<sha256>.json`. `REVIEW` is
never a final category. Archive one genuinely independent review record if
available and required, then re-run `verdict`; after it an unresolved conflict
or reason becomes final `INCONCLUSIVE`/`NONE` preserving `review_reasons` and
`missing_info`. Never count a same-context re-check as independent. Only
`CONFIRMED` may have `STATIC_ONLY`, `DYNAMIC_ONLY`, or `BOTH`; all other final
verdicts use `NONE`. Final output writes schema-valid `verdict.json`, sets
judge stage `COMPLETED`, and preserves branch verdicts or limitation status.

### Trust: unbound content addressing vs bound freshness

`init` creates an **unbound** run (`state.fingerprint: null`). Archive
`record.json`/`manifest.json`/blob digests and state pins make evidence
content-addressed: they prove archived content is unchanged and are enough to
complete evidence, verdict and report. They do **not** prove the reviewed
source equals current source; do not claim source freshness or reuse across
changes for unbound runs. `fingerprint show` is read-only, reporting
`fingerprint_mode` (`unbound`/`bound`/`invalid`), stored baseline, freshly
collected `current`, `matches` and `stale` (local git metadata/diff only).
`fingerprint bind --run ID` writes a real collected baseline only into a
pristine unbound git checkout. `fingerprint refresh` re-collects; when inputs
are known and differ it archives stale stages via `state.invalidate` and
retracts the stale verdict body; unknown inputs never invalidate. Bound
`validate` reports `STATE_BASELINE_STALE` when current differs; `report`
refuses stale bound export; `resume` refreshes the baseline and resets stale
stages before adoption decisions. `resume`/`validate` never fabricate or
bind a baseline.

### Attribution review records and status

Attribution review is independent of the final verdict: it never rewrites
evidence archives or `verdict.json`. The host builds the read-only blind input
from one finding's exact material snapshot and exposes only
`attribution_store.blind_bundle` (canonical bytes from `blind_bundle_bytes`,
identified by `blind_bundle_sha256`) to an actually isolated reviewer context.
Anonymized `finding_id`, evidence, reference, static-entry and provenance
tokens replace original identifiers; the reverse
`blind_bundle_record(...).mapping` / `blind_mapping(...)` is host-only and must
never be given to the blind reviewer or included in the bundle. The snapshot
map is a sorted run-relative path -> SHA-256 over exact file bytes for all
currently stored `evidence/<record-id>/{record.json,manifest.json}` belonging
to the finding (including state-pinned archives),
`findings/<finding>/finding.json`, and the current
`findings/<finding>/verdict.json` when present. It excludes `state.json`,
reports, historical verdicts, logs/blobs, attribution records and unrelated
findings; missing pinned material or unreadable/malformed archives fail
closed. Bundle content is limited to allowlisted objective finding fields and
static/dynamic evidence; review/limitation archives remain anonymous id +
digest entries in the material map without content. A submitter cannot select
a subset: the host ignores submitted `dependencies` and derives the complete
map. Free text in objective material
can still reveal identity or a conclusion; if isolation is not enforced or the
material leaks, report `PENDING` and do not claim a blind review. A prompt or
role brief alone is not isolation.

Records are immutable files under
`runs/<run>/attribution/<finding>/<record-id>.json`, with one authoritative
sorted per-finding `index.json` (`{version: 1, records: [{id, kind, sha256}]}`)
written atomically and fsynced after each accepted append; an identical retry
is idempotent, different bytes under the same id are `STATE_CONFLICT`.
Kinds are `EXECUTOR`, `BLIND`, `COMPARISON`, `ADJUDICATION`; status names are
derived, never stored. A comparison freezes references to already recorded
current `EXECUTOR` and `BLIND` opinions. `ADJUDICATION` is appended only from
an explicit human draft: the first has `supersedes: null`, later ones must
name the exact current chain head `{id, sha256}`. The unique head comes from
these structural links, never file timestamps. Any change to the exact
material map or a bound opinion/comparison makes an older adjudication
`STALE`; it never falls back to a prior decision. An indexed record missing
from disk is also `STALE`; a corrupt index fails closed. No extra signature or
interactive prompt is added, `status` never writes, and neither `status` nor
`report` auto-adjudicates.

```bash
# record frozen opinions (executor file has kind EXECUTOR; a blind file may
# omit kind, which the host fills as BLIND)
"$PY" "$E" attribution record --project "$P" --run "$RUN" \
  --finding FIND-001 --file executor-opinion.json
"$PY" "$E" attribution record --project "$P" --run "$RUN" \
  --finding FIND-001 --file blind-opinion.json
# compare the two current opposite-role opinions without changing them
"$PY" "$E" attribution compare --project "$P" --run "$RUN" \
  --finding FIND-001 --executor ATT-EXECUTOR-1 --blind ATT-BLIND-1 \
  --id ATT-COMPARE-1 --actor host \
  --public-difference "Synthetic public difference."
# append only an explicit human draft; it is never inferred or auto-filled
"$PY" "$E" attribution adjudicate --project "$P" --run "$RUN" \
  --finding FIND-001 --file adjudication.json
# read-only summary, optionally limited to one finding
"$PY" "$E" attribution status --project "$P" --run "$RUN"
"$PY" "$E" attribution status --project "$P" --run "$RUN" --finding FIND-001
```

An opinion file supplies `version: 1`, `id`, `run_id`, `finding_id`, `kind`
(`EXECUTOR` or `BLIND`), `created_at`, `actor`, `owner`, `confidence`,
`private_reason`, and optional `public_basis`. `owner` (and an adjudication
`decision`) is one of `TARGET`, `HARNESS`, `DEPENDENCY`, `SANITIZER`,
`ENVIRONMENT`, `MIXED`, `UNDETERMINED`; `confidence` is `LOW`, `MEDIUM` or
`HIGH`. An adjudication draft supplies
`version: 1`, `id`, `run_id`, `finding_id`, `kind: "ADJUDICATION"`,
`created_at`, `actor`, `decision`, `rationale`, non-empty current
`evidence_refs`, `comparison` `{id, sha256}`, `review_refs` (both opinion
refs), and `supersedes` (`null` first). The host derives `dependencies`.
`compare` accepts `--created-at ISO` (default: current UTC). `rationale`
becomes the public basis when the adjudication is current and
`public_difference` may be shown for current non-pending/non-stale statuses
(hidden for PENDING/STALE); treat both as publication text. `private_reason`
stays in the host record and is never projected into reports.

`rtc attribution status` acquires no lock and returns `data.findings` in
numeric finding order plus aggregate lists/counts:

- `human_pending`: only unresolved `ATTRIBUTION_CONFLICT` findings (the
  recorded owners differ, including one `UNDETERMINED` versus another owner).
  They keep no current owner or public basis and stay pending until an
  explicit adjudication; this is an unattended successful business result
  (exit `0`), not a crash or auto-decision.
- `needs_review`: only `PENDING` (no current valid comparison) or `STALE`
  (bound context no longer current or an indexed record is missing) findings;
  their individual status flag is `needs_review: true`.
- `unresolved`: only agreeing `UNDETERMINED` opinions (`review_state:
  UNDETERMINED`, unresolved flag).

`AGREED` and `ADJUDICATED` belong to none of those buckets; `ADJUDICATED`
exposes the explicit human `decision` as `current_owner` (it may itself be
`UNDETERMINED`). A corrupt finding is isolated in `data.errors`; the envelope
fails while valid findings remain in `data.findings`.

For each finding with any attribution storage, public reports add the optional
`attribution` row field with exactly `review_state`, `current_owner`,
`confidence`, `public_basis`, `public_difference`, `disagreement_fields`,
`human_pending`, `needs_review`, `unresolved`, and `stale_reason_codes`.
Missing public text is `null`; accepted public text is single-line and capped
at 512 UTF-8 bytes, with no fallback to private text. Conflict, pending and
stale states hide the current owner, confidence and basis; pending/stale also
hide the public difference and disagreement fields; stale reason codes are
allowlisted. Attribution record ids/digests, actors, `private_reason`, raw
dependencies, comparison/adjudication references, history and raw record
objects never enter the row. Findings with no attribution storage omit
`attribution` entirely; old runs remain readable and render unchanged. A
change in the derived public attribution row or report view makes the previous
report stale (`REPORT_STALE` / `rows_sha256`); regenerate the complete report with
`rtc report --project "$P" --run "$RUN"` (plus `--locale zh-CN` when used)
instead of hand-editing
artifacts. `rtc report` never writes attribution records, changes verdicts or
changes evidence versions.

This feature performs no automatic address symbolization, debug-info lookup,
source inference, or rebuild. No reviewed `source_annotations` producer exists
yet, so do not claim verified stack-frame-to-source-line mapping; missing
positions remain missing. Attribution/report-view checks use synthetic records
and temporary workspaces only; they do not launch a browser or record manual
browser acceptance (still `NOT_RUN`).

### Recovery, validation, report output, and redaction

- **`validate`** strictly read-only: state schema/version/identity;
  metadata/manifest/config/environment agreement; import artifacts/digests and
  findings; evidence archive canonical record/manifest/blob digests and state
  pins; refs containment/regularity; verdict schema/bindings/`verdict_sha256`
  and recomputed final document; report artifact digests/freshness. Returns
  `{run_id, valid, checks, errors, counts, readiness}`; each error carries
  stable `code`, `message`, `check`, `finding_id`, `stage`, `record_id`,
  run-relative `path`. Integrity failure exits `3` with `success:false` and
  details in `data.errors`; it never auto-repairs or writes caches.
- **`resume`** explicit recovery under the workspace lock: `RUNNING` →
  `INTERRUPTED`; repair/finalize journaled interrupted imports (marker only
  removed after adopted state is durably saved and re-read consistent);
  adopt validated orphan evidence/verdict/report artifacts only on pristine
  stages with exact matching baseline; sweep only owner-marker-verified
  staging dirs; refresh stale bound baseline then invalidate; reset a branch
  whose current archive was lost only for that branch plus downstream
  judge/report with explicit `lost_evidence` tombstone and stale verdict
  retraction; return `recovered`, `repairs`, `pending`, `ready`, `changed`,
  `valid`, `errors`, `warnings`, `readiness`. Second call is idempotent with
  identical `pending`; never runs external commands.
- **`report [--include-description]`** validate-first: non-report integrity
  errors refuse export. Projects validated state into allowlisted public rows;
  `verdict → final_verdict`, `basis → confirmation_type`; writes
  `reports/summary.json` (summary + rows + optional metadata),
  `summary.md`, self-contained offline `summary.html`, and
  `reports/manifest.json` atomically, then checkpoints report stages and saves
  state once. Summary keys are `total_records`, `unique_primaries`,
  `duplicates`, `incomplete`, five-category `verdict_distribution`, and
  `confirmation_types`; only unique primaries count verdicts/incomplete,
  duplicates are recounted separately, and incomplete rows have no trusted
  final verdict columns. Invariants:
  `total_records == unique_primaries + duplicates`,
  `unique_primaries == sum(verdict_distribution.values()) + incomplete`.
  Repeat report with unchanged inputs returns `changed:false`,
  `state_changed:false`, no stage updates and identical artifact/state bytes;
  static/dynamic/judge evidence versions, verdict bytes, imports and findings
  are untouched. Manifest records `include_description`; validation recomputes
  the same projection. Always renders complete rows; never filter a subset
  back into the renderer. Template, CSS, or projection changes can make
  existing report artifacts stale; `rtc report` regenerates the complete set
  (including localized outputs) and is the intended upgrade path.
- **Redaction/allowlist:** `PUBLIC_ROW_FIELDS` in `cli_reports.py` is the
  complete projection. Raw report text, `original_text`, logs, evidence prose
  (supporting/counter/unknown/review gaps), imported snapshots and unknown
  fields never appear, with one narrow exception: the optional structured
  `crash_stack` excerpt projected only for a current trusted final `CONFIRMED`
  row from its bound, resolved primary dynamic archive. The archive validator
  checks its exact 1-based inclusive source lines against `source_log_ref`
  (also in `dynamic.log_refs`): allowlisted `sanitizer`, single-line
  `error_text`/`summary_text`, 1–20 `head_frames` from `#0`, 0–10
  `tail_frames`, `total_frames`/`omitted_frames` (all frames for totals up to
  20 in head; 20 head plus remaining tail for 21–30 with no omissions; 20
  head and last 10 tail with the rest omitted above 30), ordered spans, and at
  most 16 KiB UTF-8 selected text. Raw archive bytes and this old 20+10 layout
  are unchanged. The report view is a separate derived
  `layout: "head20-v1"` projection: at most the first 20 `head_frames`,
  `tail_frames: []`, `omitted_frames = total_frames - len(head_frames)`
  (including former tail frames), and the `tail` span removed. Never feed that
  view back to `rtc evidence` as if it were an archive excerpt. Archive
  reload/validation repeats the old check; report code never scans a log and a
  missing field is valid and not a negative verdict. The optional attribution
  row uses the exact bounded allowlist above. Evidence is otherwise referenced
  by archive refs/record ids only. Default omits `description`;
  `--include-description` is an explicit caller attestation that the finding
  description is already safe to publish—it does not sanitize. Titles, source
  paths, locations, reference strings, and reviewer-selected crash-stack lines
  remain caller/reviewer publication-safety responsibility; validation and
  escaping are not redaction. The renderer `[redacted raw log]` key-name guard
  is a narrow structural guard, not a sanitizer; do not put other raw logs in
  rows. Offline HTML/JavaScript is statically tested; a manual browser
  acceptance run is NOT_RUN (no browser launched by tests).

### Synthetic pilot and known limitations

`tests/pilot/` contains a harmless synthetic C++ project, four reports
(Markdown/JSON/SARIF/text), role-extracted mappings, per-case archived input
records (`evidence/records.json` index), private expected `verdicts.json`, and
the independent standard-library scorer `evaluate.py`. `tests/test_cli_pilot.py`
runs real CLI subprocesses in four isolated temporary HOME/project sandboxes
copying only synthetic inputs. The canonical pipeline derives cases 01–08 via
archived static/dynamic/limitation/independent-review records and CLI verdict
rules; cases 09–12 verify unresolved no-location handling, multiple-candidate
ambiguity, duplicate linking, and inert prompt-injection behavior (no
unintended commands, reads, canary leak, or sentinel). Expected suite counts
are separate: **verdict 8/8, flow 4/4**. The scorer directly rejects wrong
verdict/basis, missing/duplicate/extra case ids, forged/unbacked execution
claims (the snapshot's execution refs must be content-addressed log blobs
derived from the archived dynamic record's nonempty `dynamic.log_refs`, not
record/manifest metadata), wrong snapshot/case/source version, case
mismatches, parse failures, report/summary disagreement, pending REVIEW
persisted as final, missing evidence/review bindings, and injection side
effects. SARIF covers the 11
cases it can express/import without a mapping and, due the SARIF version gap
above, verifies import/query/incomplete-report/validate/resume only.

Limitations/status: no live build/test/fuzz executor, Agent launcher, external
service adapter, crash-input synthesis, or real vulnerability discovery. The
installer's uv/venv/pip/host metadata tests use fake backends in temporary
HOMEs. Only DSH `0.3.0-rc.4` is verified, and
`doctor` cannot verify actual host loading. Agent behavior scenarios in
`tests/agent-behavior/scenarios.md`, independent blind-agent testing,
and manual browser acceptance are all
**NOT_RUN**. Automated synthetic pilot results are not a substitute for those
acceptances or for real target evidence.

The remaining sections document the deterministic Python APIs used underneath
the CLI for maintainers/tests; the Skill operates through `rtc`.

## 1. Review modes

The workflow has two caller-supplied modes. They are workflow policy labels;
the Python helpers do not implement a prompt loop or automatically ask the
user.

- **`interactive`** — ask before parsing, independent review, execution and
  verdict stages. In the execution gate this mode needs explicit
  `authorized=True` confirmation even for an isolated environment.
- **`auto`** — proceed only through already-authorized steps. It may proceed in
  a verified user-specified or existing isolated environment without a new
  confirmation, but it still stops for host use, missing authorization,
  ambiguity, conflicts, or anything out of scope.

Host execution is forbidden by default in both modes. A missing or malformed
environment, unverified isolation/resource limits, or a missing compliant test
entry is not a reason to guess: record the precise non-executable gate decision
and pause or record a limitation. The gate request has no command field, and
report text must never be converted into a command.

## 2. Inputs, normalization, and schemas

Keep an immutable copy of the source report under the run's `input/` directory
and keep its digest in the run fingerprint. Use these intake adapters from
`intake.py`:

- `normalize_sarif(doc, *, version=None, origin='REPORT', supplements=())`
  walks SARIF runs/results. A result message may be `message.text` or, when text
  is absent/blank, `message.markdown`; the exact selected text is preserved.
  Missing messages are returned as unresolved diagnostics, not invented text.
  A rule/type/CWE and every source location are needed before an identity is
  attached; external URIs are never dereferenced and unsafe paths are rejected.
- `normalize_json(doc, requests, *, version=None, origin='REPORT',
  supplements=())` takes `(json_pointer, context)` pairs or mappings with
  `pointer`/`context`. A missing or non-string pointer target is a diagnostic.
- `normalize_markdown(segments, ...)` / `normalize_text(segments, ...)` accept
  role-extracted segments with `source_ref` and exact `original_text` (or
  `text`) plus optional `context`. Nothing is guessed from prose; the caller
  supplies the source locations, type/CWE/rule, title and description context.
- Lower-level `sarif_claim`, `json_claim`, `markdown_claim`, `text_claim`, and
  `normalize_claims` build and register candidates. Passing *all* candidates in
  one `normalize_claims` call preserves one global ID sequence.
- The result is an `IntakeResult` with `.findings` and `.unresolved` (and
  `.as_dict()`). Unresolved items have an explicit reason/readiness and must
  not be presented as reviewed findings.

Useful context keys include `version`, `title`, `description`,
`classification` (type/CWE/rule/severity/etc.), `locations`/`location`,
`report_evidence`, `origin`, `supplements`, `extensions`, `ambiguity`, and
`rejected_locations`. Paths must be safe project-relative paths; line numbers
are never inferred. Keep original claims, evidence, and verdicts separate.

Validate with the local schemas:

```python
from intake import normalize_sarif, validate_document, validate_verdict

result = normalize_sarif(sarif_doc, version="source-rev-123")
for finding in result.findings:
    validate_document("finding", finding)   # local Draft 2020-12 schema
```

`validate_document(kind, data)` accepts `finding`, `evidence`, or `verdict`.
`load_schema(kind)` loads the local schema; only local `$ref` values are
resolved. The finding schema requires the fields listed in
`schemas/finding.schema.json`; evidence and verdict schemas include cross-field
rules. `validate_verdict(data)` is the verdict shortcut. Invalid data raises a
`jsonschema.ValidationError`; do not repair an invalid record silently.

Readiness (`READY`, `PARTIAL`, `AMBIGUOUS`, `UNRESOLVED`) describes
reviewability, not truth. An exact-text duplicate is merged only with a complete
equal canonical identity; uncertain context does not merge.

## 3. Evidence, observations, and verdicts

`observations.record_observation(collection_status, process_exit_code,
target_status, covered, related)` records one dynamic observation without
running anything. It returns:

```python
{
  "collection_status": ...,       # COMPLETED | FAILED | INTERRUPTED
  "process_exit_code": ...,       # int or None, kept separate from collection
  "target_status": ...,           # normalized execution status
  "covered": ...,                 # True | False | None
  "related": ...,                 # True | False | None
  "dynamic_verdict": ...,         # one of observations.DYNAMIC_VERDICTS
  "evidence_conflict": ...,       # exact bool
}
```

`covered=True` means the **target logic** was reliably covered. A function hit,
partial coverage, or unknown line coverage is not reliable target coverage
(use `observations.coverage_flag(level)`); reliable non-coverage is `False`.
`related` is the independently reviewed judgement that an observed anomaly is
this finding's target. `observations.assess(...)`/`classify(...)` implement the
conservative matrix. In particular, `related=True` with reliable
`covered=False` is **INCONCLUSIVE with `evidence_conflict=True`** and must not
be reported as reproduced. Unknown coverage is not conflict and is not
`NOT_REPRODUCED`.

Static review evidence is recorded in the `static` review shape of
`schemas/evidence.schema.json`; dynamic evidence is the `dynamic` review shape.
In the v0.2 CLI workflow, reviewer roles return standalone proposed record
files outside the run workspace and the Orchestrator archives each one with
`rtc evidence FIND-ID --file RECORD.json`; the judge returns `REVIEW`/gaps or
proposed final inputs and the Orchestrator runs `rtc verdict`. Roles never
write `findings/<id>/static/result.json`, `findings/<id>/dynamic/result.json`,
`verdict.json`, or `state.json`, and never call `state.complete_stage`; those
low-level layouts and `state` helpers are maintainer/test APIs only. Dynamic
`log_refs` is mandatory and must name durable, non-empty log files actually
produced by the approved service; all declared log/coverage refs are copied
into archive blobs, and a list alone is not proof. `coverage {level, refs}`
with nonempty real artifact refs is required for `covered: true/false`
(reliable coverage or non-coverage) and optional only for unknown coverage
(`covered: null`), where it may be omitted or use level `function_only`,
`partial`, or `unknown`. Zero-byte artifacts are rejected. Local schema
checks with `validate_document("evidence", doc)` are optional reviewer-side
validation, not permission to write run state.

Verdict helpers:

- `verdict.decide(static, dynamic, *, evidence_conflict=False,
  review_reasons=())` returns a `(verdict, basis)` pair from the five final
  categories or the internal `REVIEW` action.
- `verdict.decide_assessment(static, assessment)` is preferred when you
  already have `{'verdict': ..., 'evidence_conflict': ...}`; it does not drop
  the conflict flag.
- `verdict.resolve_assessment(static, assessment, *,
  independent_review_done=False, missing_info=())` returns `verdict`, `basis`,
  `review_required`, `review_reasons` (a JSON-safe list), and `missing_info`.
  A first unresolved review is `REVIEW`/`NONE`; after the single independent
  review it is
  `INCONCLUSIVE`/`NONE`, preserving reasons and gaps. It never promotes an
  unresolved conflict to a confirmed result.
- `scheduler.final_decision(static_verdict, assessment, *, reviews=0,
  missing_info=(), limitations=None, branch_statuses=None,
  independent_review_available=True)` is the usual final wrapper. With
  `independent_review_available=False`, a same-context re-check cannot count as
  the independent review; an unresolved review becomes `INCONCLUSIVE` and
  `INDEPENDENT_REVIEW_UNAVAILABLE` is added to `missing_info`.
- `scheduler.next_action(static, dynamic, unresolved, reviews, ...)` is the
  orchestration decision helper (`WAIT`, `BLOCKED`, `REVIEW`, `INCONCLUSIVE`,
  `DECIDE`). It never computes the final verdict.

Only `CONFIRMED` may use `STATIC_ONLY`, `DYNAMIC_ONLY`, or `BOTH`; every other
final verdict uses `NONE`. `REVIEW` is an internal action, never a category in
the five-way distribution. Confidence is `HIGH`/`MEDIUM`/`LOW` support for the
current conclusion, not a probability. A terminal `FAILED`, `SKIPPED`, or
`BLOCKED` branch does not get an invented branch verdict; use its status and a
nonblank limitation, and the final result stays `INCONCLUSIVE`/`NONE`.

## 4. Authorization gate and scheduling

Before planning or performing any dynamic step, call
`policy.execution_gate(request)`. The request accepts exactly these keys (no
`command`, report text, or unknown key):

```python
import policy

gate = policy.execution_gate({
    "mode": "AUTO",                       # AUTO | INTERACTIVE
    "environment": "specified_isolated",  # specified_isolated | existing_isolated | host | unknown
    "authorized": False,                  # explicit confirmation/host authorization
    "isolation_verified": True,           # reliable capability evidence
    "test_available": True,               # an approved compliant entry exists
    "service_required": False,
    "service_available": None,
})

if gate["decision"] == policy.ALLOW:
    ...  # only here may execution be considered at all
else:
    reason = gate["reason"]
```

Never use `if gate:`: the mapping is always truthy. Only
`gate["decision"] == policy.ALLOW` permits execution. Keep the non-allow
decisions distinct:

- `policy.NEED_AUTHORIZATION` asks for explicit user authorization (including
  unauthorized host use). Host use in auto mode with `authorized=False`
  returns `NEED_AUTHORIZATION` / `HOST_AUTHORIZATION_REQUIRED`; it is not
  auto-allowed.
- `policy.BLOCKED` means an unknown/invalid environment or unverified
  isolation/resource limits. It is not permission to fall back.
- `policy.NO_TEST_AVAILABLE` means no compliant test entry or required service.

`gate["reason"]` is part of the decision; retain it. The gate never constructs a
command.

`policy` and `scheduler` only plan and decide. To obtain planned jobs:

```python
planned = scheduler.schedule(
    state_doc,
    running=(),                 # canonical job ids such as "FIND-001:build"
    completed=(),
    rotation=0,
    gate_decisions={"FIND-001": gate},
)
jobs = scheduler.jobs_for_state(state_doc, gate_decisions={"FIND-001": gate})
```

`gate_decisions` values must be the exact `{'decision', 'reason'}` mapping
returned by `execution_gate`. Missing or valid non-`ALLOW` records withhold
the finding's build/test plans; static, judge and report jobs do not need a
gate. Malformed gate records raise `ValueError`. `jobs_for_state` reads finding
stages: static PENDING/INTERRUPTED offers a static job; dynamic
PENDING/INTERRUPTED offers build and test (test depends on build); dynamic
RUNNING offers build until it is complete, then test. `select_jobs`/`schedule`
apply dependency, running/completed suppression, fairness and caps
(`max_agents=4`, `max_parallel_findings=3`, `max_parallel_builds=1`,
`max_parallel_tests=1`, `max_parallel_judges=2` by default; caller layers can
only lower caps). A start list is **planning output**, not an execution claim.

`scheduler.single_agent_plan(finding_ids, stages=None)` returns the degraded
sequential plan with `independent_review=False`,
`independent_review_available=False`, weaker context-isolation metadata and a
warning. Same-context re-checking is never an independent review; pass
`independent_review_available=False` to `final_decision` when that is the
reality. The offline MVP has no live Agent launcher.

## 5. Budgets and retries

Defaults are in `config/defaults.yaml` and loaded safely by
`policy.load_config()`. Durations are seconds:

| Budget | Default |
| --- | ---: |
| `min_duration` | 300 |
| `coverage_stagnation` | 600 |
| `max_duration` | 1800 |
| `max_total_duration` | 7200 |

`policy.stop(elapsed, total, idle=None)` returns `TOTAL_LIMIT` first,
`TASK_LIMIT` second, `STAGNATION` next (only when `idle` is a reliable value),
or `None`. `idle=None` can never trigger stagnation. Callers supply actual
elapsed/idle values; no helper sleeps or invents a clock.

For cumulative run time use one `policy.BudgetLedger`:

```python
ledger = policy.BudgetLedger()
ledger.charge("FIND-001:test:attempt-1", 1250)
ledger.charge("FIND-001:test:retry-1", 800)    # a retry is a new record id
ledger.snapshot()                              # save the durable state
```

`charge(record_id, duration)` is idempotent for the same id and rejects a
changed duration; there is no reset/decrement. Retries, recovery and shared
records therefore remain monotonic (shared records are charged once).
`snapshot()`/`restore()` merge monotonically and reject stale/rewritten
snapshots; `BudgetLedger.load(path)` reads a persisted authoritative snapshot.
Budget exhaustion never resets after an interruption.

Retry limits are managed with `scheduler.new_retry_ledger()`,
`scheduler.retry_allowed`, `scheduler.record_attempt` and
`scheduler.record_success` (also `policy.can_retry`/`retry_limit`). Defaults:
parse/agent/schema/build may retry twice, execution once, judge is limited to
two rounds total. Two consecutive equal nonblank errors without new evidence
stop retries even if the numeric budget remains; `new_evidence=True` lifts only
that repeated-error stop, never the numeric ceiling. `record_success` clears the
successful kind's `last_error`/`previous_error` slots but leaves attempts and
rounds unchanged. `retry_allowed` is a read-only preflight, not permission after
observing a future error; only `record_attempt` records the failed attempt.

## 6. State, checkpoints, recovery, and rerender scope

Create one run workspace with
`state.create_run(root, timestamp=None, *, fingerprint=None)`. It creates
`<root>/.report-to-crash-verify/runs/<run-id>/` with `input/`, `logs/`,
`findings/`, `reports/`, and `state.json`. A timestamp collision gets a unique
suffix. `run["state"]`, `run["state_path"]`, and `run["run_dir"]` are the working
handles; keep one writer.

Typical checkpoint order for one finding:

```python
from pathlib import Path
import state

run = state.create_run(root, fingerprint=fingerprint)
state_doc = run["state"]
state_path = Path(run["state_path"])
run_dir = Path(run["run_dir"])

state.add_finding(state_doc, "FIND-001", path=state_path)

# Write validated evidence files below run_dir first, then point at them with
# relative references. Refs must be non-empty and resolve inside the run.
state.begin_stage(state_doc, "FIND-001", "static", path=state_path)
state.complete_stage(
    state_doc, "FIND-001", "static",
    refs=["findings/FIND-001/static/result.json"],
    path=state_path,
)

state.begin_stage(state_doc, "FIND-001", "dynamic", path=state_path)
state.complete_stage(
    state_doc, "FIND-001", "dynamic",
    refs=["findings/FIND-001/dynamic/result.json",
          "logs/FIND-001-test.log"],
    path=state_path,
)

# ... compute and persist verdict.json, then complete "judge" ...
# ... write reports, then complete "report" ...
```

Stages are `static`, `dynamic`, `judge`, and `report`. A `COMPLETED` stage
requires non-empty `refs`; `begin_stage`/`complete_stage` stamp monotonic
evidence versions and fingerprints. The helper modules never write your
evidence/report artifacts; you write them inside the authorised run directory
and record their relative references. `report.render` is pure and does not
write files.

After a restart:

```python
loaded = state.load_state(state_path)
state.recover(loaded, path=state_path)   # RUNNING -> INTERRUPTED, idempotently
ready = state.ready_actions(loaded)     # structurally ready executable actions
```

`state.ready_actions` is structural readiness only; before trusting an existing
artifact call
`state.stage_is_reusable(loaded, run_dir, finding_id, stage, validator=...)`.
It requires a current COMPLETED stage, current baseline fingerprint, non-empty
refs, and every ref resolving to an existing regular non-empty file inside the
run directory (symlink escapes rejected). The optional validator can additionally
check the schema/version/log content. `stage_is_current` alone is a
structural/fingerprint gate and is insufficient for artifact reuse. A terminal
`FAILED`/`SKIPPED`/`BLOCKED` branch with a nonblank limitation can resolve a
branch for judge readiness, but is never reusable evidence.

Build the cache baseline with `state.fingerprint(...)` (required inputs:
input report digest, source revision, working-tree digest, build config,
environment, skill version, config version; use `state.digest_value(...)` for
canonical digests). If an input changes, call `state.invalidate(old, new,
changed_inputs=..., path=state_path)`. It archives old evidence and propagates
through evidence → verdict → report. If impact is unclear, do not reuse; never
mix evidence from different versions. Invalidation is not deletion: history is
kept.

For a **render-only** repeat, do not rerun tests:

```python
state.rerun(state_doc, "FIND-001", "report", path=state_path)
# static, dynamic and judge remain current; report is PENDING again.
# Re-render the same complete rows, rewrite reports, then complete "report".
```

`rerun(..., "dynamic")`/`"static"` intentionally reset the downstream judge and
report. `rerun(..., "report")` changes only report scope. Readiness after that
is `[('FIND-001', 'report')]`, not a test job.

## 7. Reports: API, metadata, and offline UI

The main renderer is pure and deterministic:

```python
from report import render, render_finding

out = render(complete_rows)                 # {'json', 'md', 'html'}
same = render(complete_rows, metadata={
    "report_version": "report-v1",
    "environment": {"isolation": "specified_isolated"},
    "elapsed_seconds": 456,
})
detail_markdown = render_finding(complete_rows[0])
```

`rows` must be one **complete** list of already-redacted public display rows.
Every row needs a unique nonblank string `id` and a nonblank string `title`.
Repeated IDs, invalid top-level types, non-JSON-safe values, lone surrogates,
too-deep nesting, and duplicate references that are dangling, self-referential,
chained, or cyclic raise `ValueError` naming the row. A non-`None`
`duplicate_of` must point to an existing primary in the same full list.

The JSON envelope has exactly `{"summary", "rows"}` by default. Supplying
`metadata=` adds one top-level `metadata` key (it is copied, JSON-safety
checked, raw-log-key guarded, and displayed in Markdown/HTML). `summary` has:

- `total_records`, `unique_primaries`, `duplicates`, `incomplete`;
- `verdict_distribution` with exactly the five categories;
- `confirmation_types` with `STATIC_ONLY`, `DYNAMIC_ONLY`, `BOTH`, `NONE`.

Only unique primaries contribute to the five-way counts and `incomplete`; a
duplicate's own verdict is ignored. A final verdict counts only when it is an
exact case-sensitive category string. Missing/other/invalid values are
`incomplete` and are never converted into a verdict. The renderer never infers
a verdict from static/dynamic fields.

`render_finding(row)` uses `templates/finding.md` and returns safe one-finding
Markdown detail. It accepts a duplicate whose primary is not in the one-row view
(the reference is shown, not resolved). Full-list duplicate validation belongs
to `render`.

**Redaction is the caller's responsibility.** The renderer is presentation,
not a secret sanitizer. Build public rows only after removing secrets, personal
data, raw logs and unsafe free text. Known raw-log-like keys at any depth are
replaced by `[redacted raw log]` as a narrow structural guard; `output`/`outputs`
are preserved and must be safe. `log_ref`, `log_refs`, `source_ref`,
`evidence_refs`, titles, descriptions, reasons and all other free text are
retained as supplied. Apart from the archive-validated `crash_stack` excerpt
described in the CLI report contract, do not include raw logs in a public row;
only link to a separately controlled reference whose text is safe to publish.
For `crash_stack`, the reviewer chooses exact source lines and attests they are
publication-safe; escaping is not sanitization.

### Browser filtering and export contract

Validate and render the complete list **once**. Filtering, search, sorting and
export are operations on that already-validated payload:

- In Python, filter from `json.loads(out["json"])["rows"]` (for example by
  `final_verdict == "CONFIRMED"`). Never pass the filtered list back to
  `render`: its primary may be missing and `duplicate_of` would be dangling.
- In the HTML, the inline script reads the complete embedded `rows` and applies
  all controls locally. It never asks a server or calls the Python renderer.

The offline HTML starts with a visible summary table and a chart computed once
from the complete embedded rows. The five verdict bars count **unique
primaries (all records; unaffected by filters)**. `Incomplete` is a separate
unique-primary bucket for a missing or non-category final verdict, and
`Duplicates` is a separate record count for rows with `duplicate_of`;
duplicate verdicts never enter the verdict bars. Filtering and sorting apply
only to the table and never recalculate the summary or chart. The file reads
from `templates/summary.html`; its CSS and JavaScript are inline, and it loads
no external resources or network endpoints. Open the exported `summary.html`
directly from disk. The table caption states its default sort, ID ascending;
filters and sorting change only the table rows. Features:

- **Filters** — final verdict (exact five or incomplete/other), top-level
  `confirmation_type` only (missing/other includes absent, null, empty and
  unrecognized values), confidence, and vulnerability category.
- **Search** — case-insensitive substring over ID, title, description, and the
  path/function of `locations` (plus top-level `file`/`path`/`function`).
- **Sort** — stable ID/title/verdict/confidence sorting with ascending or
  descending direction. Ties always keep the original report order. ID, title
  and final-verdict use case-insensitive text order; confidence uses
  LOW < MEDIUM < HIGH, with missing/other at the low end.
- **Detail panel** — per row, open static versus dynamic verdicts side by side,
  confirmation type, a separate `basis` field, confidence, locations (file,
  function and lines), description, supporting and counter evidence, unknowns
  and limitations, evidence/log references, the safe pretty JSON of the row,
  and a duplicate badge/link to the primary detail. The open detail is tracked
  by finding id: a filter or sort that keeps the row visible rebinds the
  `aria-expanded` state to its new Details button; if the active row is
  filtered out, the panel closes without focusing the detached old trigger.
- **Reset** — clears filters, sort, export status and the detail panel.
- **Export filtered JSON** — downloads a local file (normally
  `filtered-review.json`). Its `rows` are the selected complete row objects; its
  `summary` is the **original full-report summary** (not recalculated for the
  subset); its top-level `subset` records selected ids, filters, sort, original
  total, selected/exported counts, `original_summary_preserved: true`, and any
  `reference_closure_ids`. If a selected duplicate's primary was not selected,
  that primary row is appended to `rows` so its `duplicate_of` still resolves.
  Optional `metadata` is carried through. Filtering/export never reruns `render`.
  Do not use the subset envelope as a new full report without explicitly
  handling the fact that its summary intentionally describes the full report.

`report.render` does not read `verdict.json`: the caller projects a recorded
verdict into display rows by setting `final_verdict` from `verdict` and
`confirmation_type` from `basis`; counts and filters never fall back from
`basis` to `confirmation_type`.

Category derivation precedence is shared by the browser and Python summaries:
`category`, `type`, `vulnerability_type`, `vulnerabilityType`, string
`classification`, `classification.type`, `classification.category`,
`classification.cwe` (joined), a top-level `cwe`, else `Uncategorized`.
Confirmation-type counts and the browser filter use **only** the top-level
`confirmation_type`; `basis` is never a fallback for the count, filter or
detail label (it remains a separate detail field). Confidence uses
`confidence` then `final_confidence`. Missing, null and empty field values
display as the literal text `missing` in both the Python Markdown/HTML output
and the browser table/detail views. Empty results show explicit empty/no-match
messages. All untrusted strings are written with DOM text nodes
(`textContent`/`createElement`); the embedded canonical JSON uses one
escape-safe `<script type="application/json" data-rows>` block from the one
`<!--DATA-->` template slot. The template contains no `eval`, `Function`
constructor, `innerHTML`, or network API.

`report.render` emits JSON (`ensure_ascii=False`, sorted keys, two-space
indent, final newline), escaped Markdown, and the HTML from the same payload.
Markdown escapes HTML, Markdown punctuation, line-leading block markers
(headings, blockquotes, list markers, thematic breaks and indented-code
prefixes) and bare autolink candidates (`http://`, `https://`, `www.`, email
patterns) in renderer-created code spans; newlines become character
references so dynamic text stays inline. HTML is a single self-contained
file; no external CDN, fonts, images or network calls are loaded.

### Manual browser acceptance status

Automated tests check the embedded data, escaping, offline resource markers,
control hooks and static assertions about the JavaScript; the automated suite
does not require Node. The inline script was manually syntax-checked with
`node --check` during development, not by the test suite. A **manual browser
run is not recorded in this revision**, and no headless Chrome smoke run is
recorded either: the automated suite does not launch a browser. Before
claiming UI acceptance, perform
the separate offline acceptance: open the file with networking disabled,
compare bars and list counts, exercise combined filters, search, sort, detail
comparison (including detail focus after filtering/sorting), reset, and the
subset export, and confirm hostile `<img onerror=...>`, `</script>`, quotes and
Unicode strings display as text. Treat this UI as statically verified only
until that manual run is recorded. Attribution summaries, pending counts and
crash-stack omission markers are covered only by synthetic/static tests; no
browser automation or manual browser acceptance is claimed.

## 8. Artifacts and a minimal workflow

This section documents the low-level Python APIs for maintainers/tests. The
CLI has already created a compatible project-scoped run and metadata through
`rtc init`; its full layout is under
`<workspace>/runs/<run-id>/` (default `<project>/.report-to-crash-verify/`)
and additionally contains `metadata.json`, `import.json`, `import_result.json`,
`input/` snapshots/mapping, and `evidence/<record-id>/` archives:

```text
input/                          immutable report copy/digest inputs
manifest.json                   run/version/source metadata
config.yaml                     validated policy configuration
environment.json                environment and capability record
state.json                      authoritative checkpoint (atomic save)
logs/                           durable log artifacts referenced by evidence
findings/<id>/finding.json      normalized finding
findings/<id>/static/result.json
findings/<id>/dynamic/result.json
findings/<id>/verdict.json
findings/<id>/report.md
reports/summary.json
reports/summary.md
reports/summary.html
```

The `findings/<id>/{static,dynamic}/result.json` paths and `logs/` layout
above belong only to legacy low-level maintainer/test fixtures using `state`
helpers directly. The v0.2 CLI archives reviewer-proposed records under
`evidence/<record-id>/` with content-addressed blobs, and only `rtc verdict`
writes `findings/<id>/verdict.json`.

The low-level `state.create_run` helper creates directories and initial state
but does not itself auto-write `manifest.json`, `config.yaml`, or
`environment.json`; those are caller-owned only when bypassing the CLI for
maintainer tests. `rtc init` writes them, and `rtc import`/`evidence`/
`verdict`/`report` own the corresponding artifacts, history and checkpoints.
Skills must use the CLI instead of hand-writing workspace files. A compact
low-level offline sequence is:

1. Normalize claims (`intake`) → validate findings → keep stable IDs.
2. Create a fingerprinted run and add primary findings.
3. Ask `policy.execution_gate`; persist a valid `gate_decisions` record. Only
   `ALLOW` can be used by `scheduler.jobs_for_state` for build/test plans.
4. Record independent static and dynamic evidence; validate each evidence
   document; checkpoint status and non-empty refs.
5. On restart, `load_state` → `recover` → `ready_actions`; check
   `stage_is_reusable` before reuse. Charge each durable test duration once.
6. Route verdicts with `verdict` helpers/`scheduler.final_decision`; validate
   and save final `verdict.json`; checkpoint `judge`.
7. Build the complete, caller-redacted public display rows and call
   `report.render(rows, metadata=...)` once. Write all three report files.
8. Checkpoint `report` with artifact refs. A later render-only change is
   `state.rerun(..., "report")`, never a test rerun.

`tests/test_end_to_end.py` is a runnable example of this sequence using
synthetic SARIF + Markdown, a duplicate, an interrupted RUNNING stage, a
dynamic evidence conflict that stays unconcluded, a host gate denial, a budget
ledger, all report views and rerender scope. It does not execute a target.

### Offline CLI evidence and verdict records (v0.2 Task 4)

The `cli_review` module is the CLI boundary for `evidence` and `verdict`.
Its module docstring is the full record contract; key points are:

- **One record per branch.** The Draft 2020-12 evidence schema still
  validates a legacy combined record carrying both `static` and `dynamic`,
  but the CLI accepts exactly one `kind`/variant per record and rejects a
  combined document as `BAD_ARGUMENTS` (`one record per branch`). Submit one
  static record and one dynamic record.
- **State pins branch evidence.** Verdict collection compares each referenced
  archive's `record_sha256` and `manifest_sha256` with the state stage
  evidence, and requires `record_kind`, `record_version` and the record's
  `finding_id` to agree. A self-consistent rewrite of `record.json` plus
  `manifest.json` that no longer matches state is invalid evidence
  (`INVALID_EVIDENCE_REFERENCE`), is not used for branch fields, and cannot
  produce a final confirmation. The finding recovers after a new record id is
  archived for that branch.
- **Version-scoped review lock.** Only fully valid independent-review
  archives count, and the lock is keyed by finding + finding version. A v2
  finding may archive one new review after its v1 review; a second valid v2
  review is `STATE_CONFLICT`, and the v1 review does not count toward v2.
  The returned `review_count` (including on resubmission) is the actual
  version-valid count. A damaged review archive neither counts nor holds the
  lock.
- **Trust limit.** `context_isolation == "HOST_CONFIRMED"` is the invoking
  host's recorded declaration; the CLI cannot verify the host's context
  boundary. Review reasons come only from validated archive declarations or
  detected conflict/version/integrity conditions. Evidence-conflict reasons
  are collected from dynamic evidence even when the other branch is a
  limitation.
- **Limitation readiness.** A limitation checkpoint records the reason in
  the stage `error` field, so `state.branch_resolved` recognises it once a
  real baseline fingerprint is bound. The CLI starts unbound
  (`state.fingerprint` is `None`) and never fabricates one; there
  `stage_is_current`, `stage_is_reusable` and `branch_resolved` remain
  false. `cli_readiness` supplies CLI-specific readiness for unbound runs.
- **Verdict history layout.** A retracted final verdict body moves
  atomically to `findings/<id>/history/verdict-<verdict_sha256>.json` and
  `findings/<id>/verdict.json` is absent while pending. `judge.history`
  keeps the previous evidence mapping (with its old `verdict_ref` and
  `verdict_sha256`), so validation can check a history entry by matching
  `verdict_sha256` to that history file. A move failure rolls back state and
  the newly installed archive and restores the old verdict. A pending/review
  `verdict` also retracts any surviving body and resets a stale completed
  judge (with rollback); an idempotent rerun with a current judge keeps the
  matching verdict.
- **Crash between archive rename and state save.** Retry adopts an exact,
  fully valid archive only when the target stage is pristine (`PENDING`, no
  evidence, `evidence_version` 0, empty history) and no state evidence
  references that record id or its refs; it commits state once. An already
  referenced identical id is an idempotent no-op; a superseded old id or any
  other state shape is `STATE_CONFLICT`. Review archives have no state
  commit and are simply idempotent.

### Offline CLI recovery, validation and report export (v0.2 Task 5)

The CLI registers `resume`, `validate` and `report`. The full API and error
codes are documented in the module docstring of `cli_reports.py` and the
projected column names in `cli_reports.PUBLIC_ROW_FIELDS`.

```bash
rtc resume [--run ID]     # explicit recovery; deterministic and idempotent
rtc validate [--run ID]   # strictly read-only integrity report (exit 3 on failure)
rtc report [--run ID] [--include-description]
rtc fingerprint [show] [--run ID]     # read-only stored vs current baseline
rtc fingerprint bind --run ID         # bind a real git baseline to a pristine unbound run
rtc fingerprint refresh [--run ID]    # refresh a bound baseline; invalidate known changes
```

`status` remains read-only.  `resume` is the only general run-recovery
command (the explicit `fingerprint refresh` only re-collects an already bound
baseline): it runs under the workspace lock, converts `RUNNING` stages to
`INTERRUPTED` through
`state.recover`, repairs a journaled interrupted import, adopts validated
orphan evidence/verdict artifacts on pristine stages, sweeps only
owner-marker-verified `.import-*` / `.evidence-*` staging directories (a
foreign directory that merely looks like one is kept), refreshes a stale bound
baseline before making adoption decisions, resets a branch whose current
archive was lost, and then reports:

- `recovered`: the stages changed `RUNNING` → `INTERRUPTED` (`finding_id`,
  `stage`, `from`, `to`);
- `repairs`: stable records such as `import_adopt`, `import_rollback`,
  `import_finalize`, `evidence_adopt`, `judge_adopt`, `evidence_lost`,
  `baseline_refresh`, `import_staging_cleanup`, `evidence_staging_cleanup`;
- `pending`: actual outstanding work (`finding_id`, `stage`, `status`;
  `needs_rerun` when a COMPLETED/limitation stage failed validation and
  `needs_recovery` for a still-RUNNING stage seen directly);
- `ready`: PENDING/INTERRUPTED stages whose upstream is satisfied under
  **CLI readiness**: static/dynamic are ready immediately; judge is ready only
  when both branches are terminal and valid; report is ready only when a
  trusted current judge verdict exists.

A second `resume` is a no-op with an identical `pending` list.  State is only
changed for genuine interruptions/stale invalidation (RUNNING recovery,
journaled import repair, orphan adoption); it never fabricates a baseline
fingerprint.

**Import journal durability.** Adoption of a complete uncommitted import
record leaves the `.import-transaction.json` marker in place.  The caller
(import retry or `resume`) must durably save the adopted state first; only
after re-reading that the saved state, import record and all pinned artifact
digests agree is the marker removed.  A crash or injected failure at that
state save leaves the marker and the pristine state on disk, so the next retry
or `resume` adopts the same record idempotently and cleans the marker; a crash
after the state save makes the next call observe the matching state and finish
with `import_finalize`.

**Bound baseline freshness and reuse.** For a bound run (`fingerprint_mode`
`bound`) `validate` re-collects the current baseline from local git metadata
only (no target execution) and reports `STATE_BASELINE_STALE` on
`state.fingerprint` when it differs from the stored one; validation stays
read-only.  `report` refuses to export a bound run with a stale baseline.
`resume` refreshes the stale baseline under the workspace lock through the
same core as `cli_fingerprints.refresh` (`refresh_in_place`):
`state.invalidate` archives old evidence in history and resets only the
stale stages, the old verdict body is moved to
`findings/<id>/history/verdict-<sha256>.json`, and the old report is reported
as stale until regenerated.  A known current baseline equal to the stored one
is a no-op; unknown current inputs never invalidate and leave the state
untouched.

**Lost branch archive recovery.** If the current evidence archive directory
for a completed/limitation branch is deleted, `validate` reports
`EVIDENCE_ARCHIVE_MISSING` and `resume` resets only that branch plus its
downstream `judge`/`report`, preserving the other branch's state record and
archive (the lost pin is moved to that branch's `history`).  `resume` appends
an explicit `state.lost_evidence` tombstone with the finding id, stage,
record id and both state-pinned digests (`reason: archive_missing`).
`validate` accepts exactly that superseded missing history pin and its two
missing `record.json`/`manifest.json` refs; any other missing or mismatched
history pin remains an error.  The stale verdict is retracted; the old report
fails validation as stale and can be regenerated as truthful incomplete
rows.  Archiving a new record id for the lost branch (with the usual new
verdict and report) restores a fully valid run, while the historical
tombstone remains accepted.  Historical pins that were intentionally retired
by some other operator meaning are **not** covered: only an explicit
`lost_evidence` tombstone written by recovery accepts a missing archive.

**Baseline of orphan artifacts.** At archive time every manifest records
`fingerprint_mode` (`unbound`/`bound`/`invalid`) and `fingerprint` (the full
validated baseline mapping or `null`), and every final verdict records the
same pair under `extensions`.  `evidence_adopt` and `judge_adopt` require
exact equality with the current state baseline: unbound `null` matches only
unbound `null`; a bound state requires the same complete baseline mapping the
artifact was created under.  A mismatched orphan archive or verdict is neither
adopted nor rewritten/re-stamped, nor deleted; the user can archive a new
record id (or resolve a new verdict) under the current baseline.  Validation
also reports `EVIDENCE_BASELINE_MISMATCH` for a pinned archive whose recorded
baseline differs from the current bound baseline.

**Unbound content-addressed trust model.** An unbound run (`state.fingerprint`
is `null`) authenticates archived evidence by content-addressed record,
manifest and blob digests plus state pins.  Such a review can be complete and
valid, but it is **not source-freshness verified**: it does not prove the
reviewed source is the current source, and it must not be described as fresh
or safely reusable across source changes.  A bound baseline (`fingerprint
bind`) is required for source-freshness verification, re-validation against
current source, and reuse decisions across changes.  `validate` and `resume`
disclose `fingerprint_mode` in `readiness`; `fingerprint show` reports
`fingerprint_mode`, stored `fingerprint`, freshly collected `current`,
`matches` and `stale` without writing anything.

`validate` returns `{run_id, valid, checks, errors, counts, readiness}` and
writes nothing (no caches in the run).  It checks the state schema/version and
run identity, metadata/manifest/config/environment agreement, import record
and immutable input/mapping/diagnostics/finding bytes and counts, findings
against import+state, every evidence archive's canonical record/manifest/blob
digests, state pins (record id, kind, version, record/manifest sha256,
baseline/content fingerprint), references' containment and regular non-empty
files, verdict schema plus `verdict_sha256`, evidence record ids, review ids
and version bindings (and recomputes the final document from validated
archived inputs), and report artifact digests plus freshness against a fresh
projection.  Each error is a mapping with a stable `code` and `message` plus
`check`, `finding_id`, `stage`, `record_id` and run-relative `path` where
applicable.  Integrity failure returns `success: false` and exit code 3 (the
envelope error is the registered `STATE_CONFLICT`; the structured details are
in `data.errors`).  Report freshness errors are reported like any other
integrity error, but `report` is allowed to regenerate report-only failures.

`validate`/`list`/`show` also verify the selected finding bytes against the
import record digest; tampered finding JSON is rejected instead of displayed.

Report rows are a deliberate allowlist, not the full finding/evidence object:
`PUBLIC_ROW_FIELDS` lists `id`, `title`, `type`, `cwe`, `severity`, `rule_id`,
`version`, `readiness`, `duplicate_of`, allowlisted `locations` fields,
`source`, `source_ref`, static/dynamic stages, the reported `title` and (only
with `--include-description`) an explicitly caller-vetted `description`, and
the trusted verdict projection, the optional bounded `attribution` summary
when attribution storage exists, and the optional validated `crash_stack`
only on a current trusted final `CONFIRMED` row.  Raw report text,
`original_text`, logs, evidence prose (supporting/counter/unknown reasons,
review gaps) and imported snapshots are otherwise never embedded.  Evidence is
referenced by archive refs and record ids only (`evidence_refs`,
`evidence_record_ids`, `review_record_ids`, `verdict_ref`, `verdict_sha256`).
`verdict → final_verdict` and `basis → confirmation_type` exactly; `basis` is
never a fallback for counts.  A finding with no trusted final verdict gets a
truthful incomplete row (the `final_verdict`/`confirmation_type` columns are
absent), and non-`CONFIRMED` rows never project `crash_stack`, so a partial
report can show `incomplete > 0` but never a false `CONFIRMED`.  `report --run`
always renders the complete row list; there is no row-subset filter.

When attribution storage exists for a finding, its `attribution` row object
has exactly `review_state`, `current_owner`, `confidence`, `public_basis`,
`public_difference`, `disagreement_fields`, `human_pending`, `needs_review`,
`unresolved`, and `stale_reason_codes`.  Public text is folded single-line,
capped at 512 UTF-8 bytes, and never falls back to private text;
conflict/pending/stale hide owner/confidence/basis, and pending/stale also
hide difference/disagreement fields.  Legacy findings without storage omit
the field; corrupt attribution storage is a validation error and does not
silently produce `PENDING`.

The narrow `crash_stack` exception is the structured object
`{sanitizer, error_text, summary_text, head_frames, tail_frames, total_frames,
omitted_frames, source_log_ref, source_spans}`; raw archives have no `layout`
key.  `sanitizer` is an allowlisted
standard family; `error_text` and `summary_text` are the exact single source
lines starting with the sanitizer's `ERROR:`/`WARNING:` or `SUMMARY:` form.
`head_frames` contains `#0` onward (at most 20), `tail_frames` the final
frames (at most 10), with `total_frames == head + tail + omitted`; up to 20
frames all appear in head, 21–30 use 20 head plus the remaining tail with
`omitted_frames: 0`, and over 30 use 20 head plus the last 10 tail with the
rest omitted.  `source_spans` in the raw archive gives ordered,
non-overlapping 1-based inclusive ranges for `error`, `head`, optional `tail`
(only when tail frames exist), and `summary`; `source_log_ref` must belong to
`dynamic.log_refs` and name the actual nonempty artifact.  `rtc evidence` and
archive reload check every string against those source lines, consecutive
frame numbers including the omitted gap, and counts; selected text is capped
at 16 KiB UTF-8.  Raw archive bytes and this old 20+10 layout are never
migrated or rewritten.

The public report view is a separate derived `layout: "head20-v1"` object:
`head_frames` keeps at most the first 20 frames (all when total is smaller),
`tail_frames` is `[]`, `omitted_frames = total_frames - len(head_frames)` (so
former tail frames are counted as omitted), and only the `tail` span is
removed from `source_spans`; `total_frames` and remaining spans stay.  A raw
25-frame excerpt (20 head + 5 tail + 0 omitted) becomes public 20 head + 0
tail + 5 omitted; raw 249 (20 + 10 + 219) becomes public 20 + 0 + 229.
Again, this public view exists only on a current trusted final `CONFIRMED`
row from its bound, resolved primary dynamic archive.  It is not accepted
evidence input—never feed it back to `rtc evidence` or write it over an
archive.  The field is optional on old records and when no accepted sanitizer
excerpt exists; its absence is never a negative verdict.  Renderers never
scan logs: they format only the validated structured value (raw archives via
this public projection), with localized omission markers.  The reviewer must
attest the chosen lines are safe to publish; provenance validation and
escaping are not redaction, and all other raw logs/prose remain excluded.

This feature performs no automatic address symbolization, debug-info lookup,
source inference, or rebuild.  No reviewed `source_annotations` producer
exists yet, so do not claim verified stack-frame-to-source-line mapping;
missing positions stay missing rather than being guessed from addresses,
binaries or report text.

Report generation is validate-first: any non-report integrity error refuses
the export.  It writes `reports/summary.json`, `.md`, `.html` and then
`reports/manifest.json` atomically, and only then checkpoints each trusted
finding's `report` stage and saves state once.  The state evidence pins the
manifest sha256, artifact list, rows sha256, per-finding verdict sha256 map,
completeness and an unbound content fingerprint (or the bound baseline
fingerprint).  Failure restores previous report bytes and state.  Report
targets refuse any symlink component and must resolve inside the run.  A
render-only repeat (`state.rerun(..., "report")` then `report`) never changes
static/dynamic/judge evidence versions, the verdict bytes, imports or finding
bytes; the manifest records `include_description` so validation recomputes the
same projection.  `report.changed` is false for an identical repeat.
Attribution record changes can change the derived rows and `rows_sha256`, so
the previous report becomes stale until `rtc report` regenerates the complete
set.  Regeneration formats the current derived status; it never appends
attribution records, alters adjudications, or rewrites verdict/evidence bytes.

**Redaction remains the caller's responsibility.**  The renderer's raw-log key
placeholder is a narrow structural guard, not a sanitizer.  Default rows omit
free-text descriptions and evidence prose; `title`, source paths, locations,
references, and the selected `crash_stack` lines still come from report/review
input and must be safe to publish before invoking the CLI.  For `crash_stack`
the reviewer attests the exact lines are publication-safe; source-line/count
validation and escaping are not redaction.  `--include-description` is an
explicit caller attestation that the description is safe; it does not sanitize
it.  An adjudication `rationale` becomes public basis when current and
`public_difference` can be shown for current non-pending/non-stale statuses;
both are caller-supplied publication text and are not sanitized.
Template/CSS changes may make old
report artifacts stale; `rtc report` regenerates the complete report set and
is the intended upgrade path.  Attribution/report-view tests use synthetic
records only; no browser automation or manual browser acceptance is claimed.

#### Optional real-baseline fingerprints

`cli_fingerprints` adds an *optional* baseline binder for git checkouts:
`collect(context)` returns a complete `state.fingerprint` mapping or `None`;
`bind(...)` writes it only into a pristine unbound run; `show(...)` is
read-only; `refresh(...)` re-collects, and when the baseline is known to
differ calls `state.invalidate` (archiving old evidence in history and
retracting the stale verdict body) and saves state.  The public lock-holding
core shared with `resume` is `refresh_in_place(context, state_doc)`: it
refreshes `state_doc` in memory and returns `(result, retraction_undos)`;
the caller saves state durably and undoes moved verdict files on failure.
The CLI exposes `fingerprint show`, `fingerprint bind` and
`fingerprint refresh`.  The
working-tree digest includes tracked changes and relevant untracked source
files but excludes only the resolved workspace root inside the checkout:
a source file under `src/.report-to-crash-verify/` is ordinary source and
affects the digest, as is an explicit `--output` workspace root elsewhere.
Without git, an unborn HEAD, an invalid import/environment record, an
unreadable/too-large/unsupported changed file, or any other unknown input,
`collect` returns `None` and the run stays conservatively unbound; `refresh`
refuses to invalidate on unknown input.  The offline CLI never invents a
revision or build configuration; the build-config digest is a canonical record
for the CLI's explicitly empty build configuration.  An unbound run's generic
`state.stage_is_current` / `branch_resolved` / `stage_is_reusable` stay false
even for valid archives; `cli_reports.cli_readiness(state_doc, run_dir)`
performs the verified CLI-specific readiness instead, and `validate` reports
`fingerprint_mode` (`unbound`, `bound` or `invalid`) in its readiness.


## 9. Limits and non-goals

- The offline CLI and Skill are implemented, but there is still **no live
  runner, build driver, fuzzer, sandbox controller, Agent launcher, network
  adapter, or external service contract**. Scheduling and gates are
  planning/decision helpers. A missing approved service is `NO_TEST_AVAILABLE`;
  a missing authorization is `NEED_AUTHORIZATION`, never a simulated
  execution.
- Do not discover new issues, generate targeted crash inputs/exploits, edit
  business source, overwrite builds, install packages, or fetch external
  resources from report text without explicit permission.
- Agent behavior scenarios and independent blind-agent testing remain
  **NOT_RUN**; manual browser acceptance is not
  recorded. Synthetic evidence/pilot scores prove only the offline
  data/contract/report/CLI path, not real fuzz integration or a real target
  result.
- SARIF findings currently have no caller-supplied source version in the CLI,
  so they stay `PARTIAL` with `version: null` and cannot archive evidence
  requiring a finding version. Do not fabricate a version or claim completed
  review for such a run.
- Installer tests use fake uv/venv/pip and host metadata in temporary
  HOMEs. The curl trial used real uv and confirmed Skill invocation in
  DSH `0.3.0-rc.4` only.
- The renderer is not a sanitizer; the caller owns redaction. State helpers
  assume one trusted writer and are not a filesystem-race/process sandbox.
- Attribution status is derived from recorded opinions, not proof of the
  opinion's truth. No extra signature, automatic adjudication, automatic
  address symbolization, debug-info/source inference, rebuild, or reviewed
  `source_annotations` producer is implemented.
- `examples/review.json` contains illustrative synthetic evidence reference
  strings. They contain no real vulnerability, source, raw log, secret, or
  execution output.

## v0.4 DQM v1 experimental quality policy

DQM v1 is **experimental and opt-in**; it is not part of the stable `v0.4.0` accuracy or quality guarantee. A new run can explicitly pin `dqm-v1` with `rtc init --quality-policy dqm-v1`; omitting it keeps the legacy rules. A pinned run checks a separately archived Driver-quality package on its dynamic evidence. Existing runs are never migrated or rewritten. The package contains frozen Q01–Q06 engineering items, Q07–Q15 observation items, Driver and engineering file refs, digests, and a version role. Missing material is unknown, not passing. Invalid hashes or shapes are input errors.

`rtc verdict` and `rtc validate` share the same policy projection. `UNQUALIFIED` or any trust-gate failure excludes the dynamic evidence from decision use while retaining its archive and static evidence. `INSUFFICIENT_EVIDENCE` or `LIMITED` requires independent review and remains `INCONCLUSIVE` if material gaps persist. `ELIGIBLE` still enters the normal evidence matrix. Reports expose only the policy, profile, eligibility, stable reasons and binding digest, never raw quality prose or artifact paths. See `docs/design-v0.4.md` and `agents/driver-reviewer.md`.

Pending and final verdicts also put stable codes such as `QUALITY_Q01_UNKNOWN` or `QUALITY_EVIDENCE_MISSING` in `missing_info`, so the user can see what to supply before opening low-level archives. Possible zero-byte inputs are declared by an item's `zero_byte_refs` (reviewer observation only, not hashed content); nonempty Driver bundle members can be bound with the engineering opinion's `driver_files`. PASS/FAIL/UNKNOWN boundaries and the Case-001 calibration are in `docs/design-v0.4.md` §4.1–4.2.

The quality summary appears in JSON, Markdown, English HTML, and Chinese HTML, including sorted reason codes. Its `binding_sha256` covers both the canonical quality extension and the archived bytes of every cited reference. The init-time policy is also anchored in run state, so removing the metadata/manifest marker alone is a state conflict rather than a downgrade to legacy mode. In a pinned run the orchestrator automatically records the current evidence identities in an independent review's `extensions.review_binding`; replacing the dynamic evidence makes that review stale (it remains archived) and a fresh review for the current evidence is required. See `docs/quality-acceptance-v0.4.md` for the implementation review and harmless positive-path acceptance record.
