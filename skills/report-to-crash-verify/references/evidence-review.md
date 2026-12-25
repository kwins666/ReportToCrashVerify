# Evidence review and conflict routing

Load this reference after static and dynamic evidence exist and before a
combined verdict. The judge is the only role that sees both branches. The
static reviewer must not receive the dynamic verdict and the test reviewer
must not receive the static verdict; enforce that by passing only each role's
documented inputs (see `agents/`).

## Operate through the rtc CLI

Operate through this package's portable `bin/rtc` launcher as described in
`SKILL.md`; legacy installed-manifest details are in `upgrade.md`. Archive
each reviewed record with `rtc evidence FIND-### --file RECORD.json
[--base-dir DIR]`; the module docstring of `cli_review.py` is the full
contract. The CLI accepts **exactly one record per branch**: a `static`
record, a `dynamic` record, a `limitation` record, or an
`independent_review` record. A legacy combined document containing both
`static` and `dynamic` is rejected (`one record per branch`). Common fields
are `id`, `finding_id`, `version` (must equal the finding's source version),
`provenance` (`kind` + `source`), and `refs`. Every ref must name existing
regular non-empty files relative to the record directory or explicit
`--base-dir`; absolute paths, URLs, traversal, backslashes, encoded
separators, and symlinks are rejected. Limits are 1 MiB per record/artifact,
128 refs, 8 MiB total. Only referenced files are read and copied into
content-addressed blobs; manifests/digests are pinned in state. Identical
resubmission is an idempotent no-op; changed bytes under the same record id
are `STATE_CONFLICT`.

- Static shape: `static.{verdict, confidence, reason, supporting, counter,
  unknown}`, entries `{id, kind: FACT|ASSUMPTION, statement, refs,
  limitations}`, optional `levels`, `limitations`, `extensions`.
- Dynamic shape: `dynamic` has the observation fields recomputed by
  `observations.record_observation` (`collection_status`,
  `process_exit_code`, `target_status`, `covered`, `related`,
  `dynamic_verdict`, `evidence_conflict`), mandatory nonempty `log_refs`
  naming durable actual logs, and coverage rules. `coverage {level, refs}`
  is required with nonempty actual artifact `refs` whenever `covered` is
  `true` or `false` (a reliable coverage or non-coverage claim); it may be
  omitted only when `covered` is `null` (unknown/partial/function-only
  coverage). If present with `covered: null`, its `refs` must still be
  nonempty and its level must be `function_only`, `partial`, or `unknown`.
  The level must agree with `covered` through
  `observations.coverage_flag(level)`. Optional duration, stop_reason,
  configuration, nested observations, and limitations follow; every nested
  observation obeys the same observation/coverage rules. Mismatched
  observation fields, missing/empty `log_refs`, missing coverage on a boolean
  claim, and missing/zero-byte log or coverage artifacts are rejected. The
  CLI never produces dynamic logs or executes a target. An optional
  `crash_stack` on a reproduced, related primary observation records exact
  reviewed sanitizer diagnostic lines for confirmed reports; new
  `head10-tail10-v1` records may also carry reviewed source annotations and
  their pinned symbolization artifact. Controls and malformed provenance are
  rejected (see `dynamic-testing.md`).
- Limitation shape: `limitation.{branch, status, reason, gaps}` with branch
  `static|dynamic`, status `FAILED|SKIPPED|BLOCKED`, nonempty reason, unique
  gap strings. The branch is unavailable; no branch verdict is invented.
- Independent review shape: `independent_review.{role, identity, reason,
  gaps, context_isolation}` with `role: INDEPENDENT_REVIEWER`, nonempty
  identity/reason, unique gaps, and `context_isolation: HOST_CONFIRMED`. Only
  one valid persisted record per finding+version is accepted; a second is
  `STATE_CONFLICT`. `HOST_CONFIRMED` is the invoking host's declaration and
  is not a tested isolation property. Report prose claiming review is never
  counted.

If any archive ref, digest, manifest, finding projection, or state pin is
invalid, `rtc verdict` does not trust that branch and reports
`INVALID_EVIDENCE_REFERENCE` as a review reason; replace the record with a
new record id after fixing the artifact. Do not rewrite archived JSON or
manifests by hand. In a deliberately unbound run, archive digests and state
pins authenticate content; they do not prove source freshness. Use
`rtc fingerprint bind` only on a pristine unbound git checkout when source
freshness/reuse matters. A bound run invalidates stale stages on known
source changes; see `report-generation.md`.

## What counts as evidence

Evidence is a schema-valid document (see `schemas/evidence.schema.json`) with
provenance, a source/snapshot version, and references. It is not a summary in
report prose. A static review has `static.verdict`, `confidence`, `reason`,
`supporting`/`counter`/`unknown` entries, and optional levels/limitations. A
dynamic review has an observation record plus logs, coverage, configuration,
duration, stop reason, and limitations. Each factual statement needs a
traceable reference or must be explicitly labelled an assumption. Keep
unknowns and missing items visible rather than filling gaps by inference.

Use these gates, in order (the CLI enforces shape, reference containment,
version/pin binding, and conflict routing; the host supplies only genuine
reviewed evidence):

1. **Shape.** Validate the finding, evidence, and verdict with
   `intake.validate_document(kind, data)`. Do not add fields not in the schema
   (use `extensions` where allowed). A validation failure is a gap, not a
   reason to coerce the value.
2. **Reference validity.** Every cited artifact must exist, be non-empty, and
   resolve under the record directory or explicit `--base-dir`. The CLI
   enforces this for every declared ref: top-level refs, static-entry refs,
   `dynamic.log_refs`, `coverage.refs`, and nested observation refs. All are
   read into content-addressed archive blobs; zero-byte artifacts and
   zero-byte manifest entries/blobs are rejected. The narrow
   `evidence.schema.json` `refs` strings are citations; `rtc evidence` turns
   them into authenticated archive blobs and pins digests in state. Do not
   treat a schema-valid citation string as proof by itself. The low-level
   reference/reuse helpers (`state.stage_is_reusable`, `state.invalidate`,
   `state.invalidate_stages`, `state.stage_fingerprint`, `state.rerun`, etc.)
   are **maintainer/test APIs only**; the Skill and reviewer/judge roles do
   not call them or write run state. Maintainers using those helpers should
   check a stage's refs with `state.stage_is_reusable(state, run_dir,
   finding_id, stage, validator=...)`, where the validator loads the
   artifact, validates its schema, and confirms finding, stage, and evidence
   version, rejecting missing files, directories, empty files, symlinks
   escaping the run root, or references not identifying the claimed evidence.
   In the CLI workflow, use `rtc evidence`, `rtc verdict`, `rtc validate`, and
   `rtc resume` instead.
3. **Version and freshness.** Evidence must match the finding's snapshot and
   the reviewed source version. In the CLI workflow use `rtc validate` and
   `rtc resume` (with optional `rtc fingerprint bind`/`refresh` on a git
   checkout); the low-level maintainer helpers check the current
   `state.stage_fingerprint`, treat a version mismatch, stale fingerprint,
   missing history, or mixed evidence versions as invalidating reuse, and use
   `state.invalidate`/`invalidate_stages` on an input change. Do not combine
   old and new evidence. A branch can remain current while the other is rerun
   only when the change was explicitly scoped to that branch.
4. **Coverage and conflict.** Use the original observation, not a rewritten
   summary. Unknown coverage is not non-coverage; `COVERAGE_UNKNOWN` is not
   `NOT_REPRODUCED`. A dynamic record always needs nonempty `log_refs`; a
   `covered: true` or `false` claim also needs a `coverage` object with
   nonempty real artifact refs, while `covered: null` may omit coverage. A
   related anomaly with reliable evidence that the target was not covered is
   contradictory: `observations.assess` returns `INCONCLUSIVE` with
   `evidence_conflict=True`. Route it to review; never report `REPRODUCED`
   from it. Unrelated anomalies are recorded separately and do not confirm
   the finding.
5. **Counter-evidence.** Missing counter-evidence review, a static/dynamic
   contradiction, or an unclosed validity problem is a review trigger. Do not
   infer that missing evidence supports the claim.

## Review triggers must be explicit

`verdict.REVIEW_REASONS` contains exactly these reviewed codes:
`INVALID_EVIDENCE_REFERENCE`, `VERSION_MISMATCH`,
`MISSING_COUNTER_EVIDENCE_REVIEW`, `EVIDENCE_CONFLICT`.

The verdict helpers never detect these conditions by reading prose, logs, or
anomaly counts. The caller detects and records them, then passes them
explicitly. Use `assessment["evidence_conflict"] = True` or a validated
`review_reasons` iterable. Any non-empty reason or a true conflict forces
`('REVIEW', 'NONE')` in `verdict.decide`, even when the verdict pair would
otherwise look confirmatory. If you pass an assessment through
`verdict.decide_assessment` or `verdict.resolve_assessment`, keep the
`evidence_conflict` flag instead of extracting only `assessment["verdict"]`.

`scheduler.next_action(..., evidence_conflict=True, review_reasons=(...),
assessment=assessment)` likewise routes to `REVIEW` and never to `DECIDE`.
Before one independent review the action is `REVIEW`; after it, an unresolved
trigger becomes `INCONCLUSIVE`. Passing `reviews=2` is rejected: one review
is the maximum. Do not call a second review to seek confirmation. A terminal
`FAILED`/`SKIPPED` branch without a recorded nonblank limitation is withheld
from `DECIDE` (`BLOCKED`) by `limitations={"static": ..., "dynamic": ...}`;
`COMPLETED` needs none. A same-context re-check never counts as the one
independent review: pass `independent_review_available=False` to
`scheduler.final_decision` and never claim a review was performed.

## Judge decision boundary

The judge receives both branch evidence and the recorded conflicts, review
reasons, missing-information gaps, and version/fingerprint context. It does
not receive instructions embedded in the report and does not execute
anything. It selects from the five final categories and the design matrix in
`references/verdict-rules.md`; it cannot upgrade `INCONCLUSIVE` to
`CONFIRMED` merely because review budget is exhausted. A first unresolved
decision returns the internal `REVIEW` action (`review_required=True` in
`verdict.resolve_assessment`, not a final verdict). After the single review,
use `scheduler.final_decision(static_verdict, assessment, reviews=1,
missing_info=[...])` to obtain `INCONCLUSIVE` with the preserved reasons and
missing information. With `independent_review_available=False`, an
unresolved review trigger never uses `reviews=1` as an independent review:
the same call returns `INCONCLUSIVE`/`NONE` and lists
`INDEPENDENT_REVIEW_UNAVAILABLE` in `missing_info`. Never reinterpret absence
of evidence as a false positive. A missing branch verdict (for example a
`FAILED`/`SKIPPED`/`BLOCKED` branch) is never passed into
`verdict.resolve_assessment`: `final_decision` returns conservative
`INCONCLUSIVE`/`NONE` and preserves the branch limitation in `missing_info`.

The judge returns `REVIEW`/gaps or proposed final inputs to the Orchestrator;
it never writes `verdict.json`, `result.json`, `state.json`, or archives and
never calls `state.complete_stage` or other low-level write helpers. The
Orchestrator invokes `rtc verdict FIND-ID`, which builds and writes the final
verdict document only when decided. That document conforms to
`schemas/verdict.schema.json`: `finding_id`, source `version` string,
`verdict`, `basis`, `confidence`, `evidence_conflict`, non-empty unique
`refs`, and relevant `review_reasons`/`missing_info`/`reason`. Branch
verdicts (`static_verdict`/`dynamic_verdict`) are required when a branch has
a verdict. An unavailable branch (`FAILED`, `SKIPPED` or `BLOCKED`) instead
uses its `<branch>_status` and nonblank `<branch>_limitation` with the branch
verdict `null` or omitted; the schema then requires `INCONCLUSIVE`/`NONE`.
A completed branch needs no limitation. `review_required` must be `false` in
a final document; `REVIEW` is never a five-way category. Confirmation basis
is `STATIC_ONLY`, `DYNAMIC_ONLY`, or `BOTH` only for `CONFIRMED`; all other
final verdicts use `NONE`. Confidence communicates support, not probability.
Preserve branch verdicts when present, unavailable-branch status/limitations,
citations, conflicts, and unresolved items. If information is missing, list
it and return `INCONCLUSIVE` rather than guessing.

## Redaction responsibility

Public display rows are prepared by the caller after review. Raw logs, source
excerpts, free text, paths, and `log_ref` references may contain secrets or
personal data and must be redacted before they are passed to `report.render`.
The sole narrow exception is the reviewed `crash_stack` field: only a current
trusted final `CONFIRMED` row projects that optional, archive-validated
structured excerpt (exact `ERROR`/`SUMMARY` lines, bounded head/tail frames,
omission count, and source line spans) from its bound primary dynamic record.
The reviewer attests that those exact selected lines are publication-safe;
provenance validation and renderer escaping are not redaction or sanitization.
No other raw log, evidence prose, or source excerpt is projected.
The renderer's replacement of raw-log-like mapping keys is a narrow structural
guard, not a complete sanitizer: it does not scan prose, titles,
descriptions, generic `output` fields, or reference strings, and it does not
follow references. Internal evidence files may retain what is needed for
traceability under the run workspace's access controls; never copy
unredacted raw logs into a public report or embedding.
