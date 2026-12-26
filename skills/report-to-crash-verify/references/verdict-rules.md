# Verdict rules and scheduling decisions

Load this reference for the judge/final-decision phase. The Python rules are
deterministic; do not add a confidence score, probability, or new verdict
category in prose.

## Through the rtc CLI

Operate through this package's portable `bin/rtc` launcher as described in
`SKILL.md`; legacy installed-manifest details are in `upgrade.md`. Archive
state-pinned evidence first with `rtc evidence FIND-### --file RECORD.json`
and then call `rtc verdict FIND-### --project DIR --run RUN`.
The CLI collects each branch from its state-pinned archive (never from a
directory listing or report prose), checks finding/version/digests, adds
detected `EVIDENCE_CONFLICT`, `VERSION_MISMATCH`, `INVALID_EVIDENCE_REFERENCE`
or explicit host-recorded `MISSING_COUNTER_EVIDENCE_REVIEW`, counts only
persisted valid independent-review archives for the finding+version, and calls
`scheduler.final_decision`. A pending result is a successful business result
(exit `0`):

- `status: PENDING`, `verdict: null`, `persisted: false` when a branch has no
  record yet; `pending` lists the missing branch work. No final verdict is
  written.
- `status: REVIEW_REQUIRED`, `verdict: REVIEW`, `basis: NONE`,
  `review_required: true`, `persisted: false`, `reviews: 0` when a review
  trigger exists (for example an evidence conflict). No `verdict.json` is
  written; any stale final body is retracted to history before returning.
  Archive one schema-valid `independent_review` record if an actually
  independent review was possible, then call `rtc verdict` again. A
  same-context re-check is never independent and must not be archived as
  `HOST_CONFIRMED`.
- `status: FINAL`, `verdict` one of the five final categories, `basis`
  `BOTH|STATIC_ONLY|DYNAMIC_ONLY|NONE`, `persisted: true`, with `reviews`
  equal to actual persisted review archives. After one unresolved independent
  review the final result is `INCONCLUSIVE`/`NONE` with `review_reasons` and
  `missing_info` preserved; never a second review, never an auto-confirmed
  conflict. A limitation branch keeps its `FAILED|SKIPPED|BLOCKED` status and
  nonblank limitation, branch verdict `null`, final `INCONCLUSIVE`/`NONE`.
- `rtc validate` re-verifies archive digests, state pins, review bindings and
  the recomputed final document. In an unbound run this is content-addressed
  authentication only, not source freshness; `rtc fingerprint bind` is the
  explicit opt-in for a real git baseline, and `refresh`/`resume` invalidate
  known source changes. Do not fabricate a baseline or verdict body.

The Python helpers below document the deterministic rules the CLI delegates
to; an interactive host should not bypass the CLI archive/verdict boundary.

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
non-`NONE` basis. Each original branch verdict that exists is preserved,
along with unavailable-branch status/limitations, conflicts, citations, and
unresolved items.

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
`review_required`, `review_reasons`, and `missing_info`; `review_reasons` and
`missing_info` are JSON-safe lists. Before the one permitted review, an
unresolved trigger yields `verdict='REVIEW'`,
`basis='NONE'`, `review_required=True`; after the review it yields
`verdict='INCONCLUSIVE'`, `basis='NONE'`, `review_required=False` with reasons
and gaps preserved. Repeating the post-review call is idempotent. `missing_info`
is a list/tuple of non-blank strings; preserve it. Never promote an unresolved
review to `CONFIRMED`. If an actual review resolves the evidence upstream,
feed the revised branch verdicts through this same matrix.

`scheduler.final_decision(static_verdict, assessment, *, reviews=0,
missing_info=(), limitations=None, branch_statuses=None,
independent_review_available=True)` delegates normal cases to
`resolve_assessment`: `reviews=0` means no independent review has happened,
`reviews=1` means it has. Any other value (including booleans) raises
`ValueError`. Only call it when a final matrix decision is intended; it is
not a way to retry an explicit `INCONCLUSIVE` action.

If a branch has no verdict (`static_verdict=None`, or `assessment` is
`None`/has no or `None` verdict), never pass that gap into
`verdict.resolve_assessment`. `final_decision` returns conservative
`INCONCLUSIVE`/`NONE`, `review_required=False`, preserves `review_reasons`
and `missing_info`, and appends the matching nonblank limitation from
`limitations` (or an explicit missing-limitation note when absent). Declare
the stage status through `branch_statuses={"static": "FAILED", ...}` when
known; an unavailable status may not carry an invented branch verdict.
`FAILED`, `SKIPPED` and `BLOCKED` branches never confirm.

`independent_review_available=False` means only a same-context re-check was
possible; it is never independent review and `reviews=1` is not treated as
one. If the matrix would require review, `final_decision` returns
`INCONCLUSIVE`/`NONE` with the reasons and gaps preserved and
`INDEPENDENT_REVIEW_UNAVAILABLE` in `missing_info`. A non-review decision
passes through normally. Never report that a review was performed when this
flag is false; the single-agent plan sets `independent_review_available` to
`false` and `dynamic_gate_required` to `true`. That plan only describes
steps: a dynamic step still needs an allowed `policy.execution_gate` record
and is not permission to execute.

## `scheduler.next_action`: status -> action

`next_action(static, dynamic, unresolved, reviews, *, evidence_conflict=False,
review_reasons=(), assessment=None, limitations=None)` is pure orchestration.
`static` and `dynamic` are branch stage statuses (`PENDING`, `RUNNING`,
`COMPLETED`, `BLOCKED`, `FAILED`, `SKIPPED`, `INTERRUPTED`):

| condition | action |
|---|---|
| either branch is `BLOCKED` | `BLOCKED` (awaiting the user) |
| otherwise either branch is `PENDING`, `RUNNING`, or `INTERRUPTED` | `WAIT` |
| both branches are terminal (`COMPLETED`, `FAILED`, `SKIPPED`), unresolved or trigger present, `reviews=0` | `REVIEW` |
| same, `reviews=1` | `INCONCLUSIVE` |
| both terminal, no trigger, `unresolved=False`, but a `FAILED`/`SKIPPED` branch has no recorded nonblank limitation | `BLOCKED` (record the limitation first) |
| both terminal, no trigger, `unresolved=False`, every `FAILED`/`SKIPPED` branch has a nonblank limitation | `DECIDE` |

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

`limitations` is `None` or a mapping with only the keys `static` and/or
`dynamic`, each mapped to a nonblank string (for example
`{"static": "source snapshot missing"}`). Missing or blank limitations for a
`FAILED`/`SKIPPED` branch turn an otherwise `DECIDE` into `BLOCKED`; they do
not suppress an unresolved `REVIEW`/`INCONCLUSIVE` path. A `COMPLETED` branch
needs no limitation. Invalid limitation shapes or values raise `ValueError`
before status shortcuts.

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
source `version` string, `verdict`, `basis`, `confidence`,
`evidence_conflict`, non-empty unique `refs`, and (when present)
`review_reasons`/`missing_info`/`reason`. A branch with a verdict keeps its
`static_verdict`/`dynamic_verdict` enum value.

## Unavailable branch representation

If a static or dynamic stage is `FAILED`, `SKIPPED` or `BLOCKED`, do not
invent a branch verdict for it. The final artifact uses
`static_status`/`dynamic_status` in `FAILED`, `SKIPPED` or `BLOCKED` plus a
nonblank `static_limitation`/`dynamic_limitation`, and leaves the matching
`static_verdict`/`dynamic_verdict` `null` or absent. The schema permits that
only with the matching status and limitation and requires the final verdict
to be `INCONCLUSIVE` with basis `NONE`. A `BLOCKED` branch means the user must
act; `FAILED`/`SKIPPED` are recorded limitations, never evidence of success
or a false positive. Normal branches keep their enum verdict and optional
`*_status: "COMPLETED"`; `COMPLETED` needs no limitation. Never record
`review_required=true` or `REVIEW` in a final artifact.

A final document must have
`review_required=false`; the internal `REVIEW` result is not schema-valid as a
final verdict. Record reviewer/judge role context and the evidence identifiers
used. Do not modify the evidence to fit a desired verdict.
