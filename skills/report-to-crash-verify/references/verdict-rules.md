# Verdict rules and scheduling decisions

Load this reference for the judge/final-decision phase. The Python rules are
deterministic; do not add a confidence score, probability, or new verdict
category in prose.

## Allowed values and meaning

Static verdicts: `CONFIRMED`, `LIKELY_TRUE`, `INCONCLUSIVE`, `LIKELY_FALSE`,
`FALSE_POSITIVE`.

Dynamic verdicts: `REPRODUCED`, `NOT_REPRODUCED`, `NOT_COVERED`,
`COVERAGE_UNKNOWN`, `BUILD_FAILED`, `EXECUTION_FAILED`, `NO_TEST_AVAILABLE`,
`INCONCLUSIVE`.

Final verdicts are the five static-category names only. `REVIEW` is an
internal action, never a final category. Confidence is `HIGH`, `MEDIUM`, or
`LOW` and measures support for the conclusion, not probability. Basis is
`STATIC_ONLY`, `DYNAMIC_ONLY`, `BOTH`, or `NONE`; only `CONFIRMED` may use a
non-`NONE` basis. Both original branch verdicts, conflicts, citations, and
unresolved items are preserved.

## Matrix and review routing

`verdict.decide(static, dynamic, *, evidence_conflict=False,
review_reasons=())` returns `(verdict, basis)`:

1. A true `evidence_conflict` or any non-empty validated `review_reasons`
   returns `('REVIEW', 'NONE')` for every otherwise-valid pair.
2. `dynamic == REPRODUCED` and `static == CONFIRMED` ->
   `('CONFIRMED', 'BOTH')`.
3. `dynamic == REPRODUCED` and `static` in `{LIKELY_TRUE, INCONCLUSIVE}` ->
   `('CONFIRMED', 'DYNAMIC_ONLY')`.
4. `dynamic == REPRODUCED` and `static` in `{LIKELY_FALSE, FALSE_POSITIVE}` ->
   `('REVIEW', 'NONE')`.
5. `static == CONFIRMED` with any other dynamic verdict ->
   `('CONFIRMED', 'STATIC_ONLY')`, permitted only when upstream static
   evidence is independently sufficient (the caller must verify that
   precondition).
6. Every other combination keeps the static verdict with basis `NONE`.

`verdict.decide_assessment(static, assessment)` is the preferred adapter. The
assessment must be a mapping with `verdict` and an explicit exact-bool
`evidence_conflict`; optional `review_reasons` must use exactly
`INVALID_EVIDENCE_REFERENCE`, `VERSION_MISMATCH`,
`MISSING_COUNTER_EVIDENCE_REVIEW`, or `EVIDENCE_CONFLICT`, without duplicates.
Do not strip the conflict flag by reading only `assessment["verdict"]`.

`verdict.resolve_assessment(static, assessment, *, independent_review_done=False,
missing_info=())` returns a fresh mapping with exactly `verdict`, `basis`,
`review_required`, `review_reasons`, and `missing_info`. Before the one
permitted review, an unresolved trigger yields `verdict='REVIEW'`,
`basis='NONE'`, `review_required=True`; after the review it yields
`verdict='INCONCLUSIVE'`, `basis='NONE'`, `review_required=False` with reasons
and gaps preserved. Repeating the post-review call is idempotent. `missing_info`
is a list/tuple of non-blank strings; preserve it. Never promote an unresolved
review to `CONFIRMED`. If an actual review resolves the evidence upstream,
feed the revised branch verdicts through this same matrix.

`scheduler.final_decision(static_verdict, assessment, *, reviews=0,
missing_info=())` is a thin wrapper over `resolve_assessment`:
`reviews=0` means no independent review has happened, `reviews=1` means it
has. Any other value (including booleans) raises `ValueError`. Only call it
when a final matrix decision is intended; it is not a way to retry an explicit
`INCONCLUSIVE` action.

## `scheduler.next_action`: status -> action

`next_action(static, dynamic, unresolved, reviews, *, evidence_conflict=False,
review_reasons=(), assessment=None)` is pure orchestration. `static` and
`dynamic` are branch stage statuses (`PENDING`, `RUNNING`, `COMPLETED`,
`BLOCKED`, `FAILED`, `SKIPPED`, `INTERRUPTED`):

| condition | action |
|---|---|
| either branch is `BLOCKED` | `BLOCKED` (awaiting the user) |
| otherwise either branch is `PENDING`, `RUNNING`, or `INTERRUPTED` | `WAIT` |
| both branches are terminal (`COMPLETED`, `FAILED`, `SKIPPED`), unresolved or trigger present, `reviews=0` | `REVIEW` |
| same, `reviews=1` | `INCONCLUSIVE` |
| both terminal, no trigger, `unresolved=False` | `DECIDE` |

The plan contract includes:

```python
next_action("RUNNING", "COMPLETED", False, 0) == "WAIT"
next_action("FAILED", "COMPLETED", True, 1) == "INCONCLUSIVE"
```

`unresolved` is an exact bool the caller sets for remaining gaps, including a
terminal limitation that is not affirmative evidence, missing counter-evidence
review, invalid/missing references, or a version mismatch. A stage `FAILED` or
`SKIPPED` is terminal for scheduling but **not** evidence success and not a
confirmation; pass `unresolved=True` (and/or explicit review reasons) when the
branch has not supplied affirmative evidence. Missing evidence never becomes
a static refutation. `FAILED`/`SKIPPED` terminal limitations do not block other
findings, and `BLOCKED` is distinct from both: it awaits the user.

`reviews` counts independent review rounds already held and must be exactly
`0` or `1` (not bool); more than one is rejected. `policy.retry_limit("judge")`
is two total judge rounds (initial decision plus at most one review), so do
not schedule any review beyond `reviews=1`. `next_action` validates
all flags before shortcuts: invalid statuses, non-bool `unresolved`/
`evidence_conflict`, invalid review reasons/counts, or a malformed assessment
raise `ValueError`. A true conflict via keyword or assessment always goes to
`REVIEW`/`INCONCLUSIVE`, never `DECIDE`; it cannot be auto-confirmed. The
assessment mapping has the same shape as `decide_assessment` accepts.

`next_action` does not compute a final verdict. On `DECIDE`, call
`verdict.resolve_assessment` or `scheduler.final_decision` with the reviewed
branch verdicts and assessment. On `INCONCLUSIVE` after one review, record
`INCONCLUSIVE` with the preserved `missing_info` and reasons; do not try a
confirming decision. `BLOCKED` is not a verdict and never permission to run a
test or build.

## Output checks

Use `intake.validate_document("verdict", document)` on the final verdict
artifact (`findings/<id>/verdict.json`). Required fields include `finding_id`,
source `version` string, `verdict`, `basis`, `confidence`, both branch
verdicts, `evidence_conflict`, non-empty unique `refs`, and (when present)
`review_reasons`/`missing_info`/`reason`. A final document must have
`review_required=false`; the internal `REVIEW` result is not schema-valid as a
final verdict. Record reviewer/judge role context and the evidence identifiers
used. Do not modify the evidence to fit a desired verdict.
