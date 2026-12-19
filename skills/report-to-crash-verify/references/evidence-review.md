# Evidence review and conflict routing

Load this reference after static and dynamic evidence exist and before a
combined verdict. The judge is the only role that sees both branches. The
static reviewer must not receive the dynamic verdict and the test reviewer
must not receive the static verdict; enforce that by passing only each role's
documented inputs (see `agents/`).

## What counts as evidence

Evidence is a schema-valid document (see `schemas/evidence.schema.json`) with
provenance, a source/snapshot version, and references. It is not a summary in
report prose. A static review has `static.verdict`, `confidence`, `reason`,
`supporting`/`counter`/`unknown` entries, and optional levels/limitations. A
dynamic review has an observation record plus logs, coverage, configuration,
duration, stop reason, and limitations. Each factual statement needs a
traceable reference or must be explicitly labelled an assumption. Keep
unknowns and missing items visible rather than filling gaps by inference.

Use these gates, in order:

1. **Shape.** Validate the finding, evidence, and verdict with
   `intake.validate_document(kind, data)`. Do not add fields not in the schema
   (use `extensions` where allowed). A validation failure is a gap, not a
   reason to coerce the value.
2. **Reference validity.** Every cited artifact must exist, be non-empty, and
   resolve under the run directory. Check a state stage's refs with
   `state.stage_is_reusable(state, run_dir, finding_id, stage,
   validator=...)`; the validator should load the artifact, validate its
   schema, and confirm its finding, stage, and evidence version. Reject a
   missing file, a directory, an empty file, a symlink escaping the run root,
   or a reference that does not identify the claimed evidence. The narrow
   `evidence.schema.json` `refs` strings are citations; the state stage's
   `refs` are workspace-relative artifact paths and must satisfy the reuse
   gate. Do not treat a schema-valid citation string as proof by itself.
3. **Version and freshness.** Evidence must match the finding's snapshot and
   the current `state.stage_fingerprint`. A version mismatch, stale
   fingerprint, missing history, or mixed evidence versions invalidates reuse.
   On an input change call `state.invalidate`/`invalidate_stages`; do not
   combine old and new evidence. A branch can remain current while the other
   is rerun only when the change was explicitly scoped to that branch.
4. **Coverage and conflict.** Use the original observation, not a rewritten
   summary. Unknown coverage is not non-coverage; `COVERAGE_UNKNOWN` is not
   `NOT_REPRODUCED`. A related anomaly with reliable evidence that the target
   was not covered is contradictory: `observations.assess` returns
   `INCONCLUSIVE` with `evidence_conflict=True`. Route it to review; never
   report `REPRODUCED` from it. Unrelated anomalies are recorded separately
   and do not confirm the finding.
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

Required output is a final verdict document conforming to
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
The renderer's replacement of raw-log-like mapping keys is a narrow structural
guard, not a complete sanitizer: it does not scan prose, titles,
descriptions, generic `output` fields, or reference strings, and it does not
follow references. Internal evidence files may retain what is needed for
traceability under the run workspace's access controls; never copy
unredacted raw logs into a public report or embedding.
