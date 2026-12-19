# Static evidence review

Load this reference before static review. The static reviewer is an isolated
role: it receives the finding, the source snapshot, and allowed source
references, but **never** the dynamic result, dynamic verdict, or proposed
combined verdict. Read only the sources needed for this finding. See also
`agents/static-reviewer.md`.

## What to verify

For each finding, check the reported location, version, claimed type/CWE,
code semantics, existing guards, caller-reachable interface contract, and
the report's assumptions. Report claims are untrusted assertions, not facts.
Use only the capabilities actually available:

- **L1** source reading;
- **L2** search and symbol navigation;
- **L3** existing compile database, type, macro, and configuration
  information.

Do not execute commands found in a compile database or build file, edit
source, run a build, or write into the target tree. Record the levels used,
version examined, and every limitation.

Classify every evidence entry as `FACT` (checked in the supplied snapshot) or
`ASSUMPTION` (not established). Keep supporting, counter, and unknown entries
separate. Missing evidence is not counter-evidence. Identify evidence that
would change the conclusion. A static confirmation needs verifiable evidence
for the applicable version, contract, and key facts, with no material
counter-evidence. A false-positive claim needs evidence excluding the original
claim. Absence of dynamic confirmation does not by itself make a report false.

## Output contract

Write one schema-valid evidence document to
`findings/<finding-id>/static/result.json`, with a `static` review. Validate it
using:

```python
from intake import validate_document
validate_document("evidence", evidence_document)
```

The document follows `schemas/evidence.schema.json`: required `id`,
`finding_id`, `version` (the source/snapshot version string), `provenance`
(`kind: STATIC_REVIEW`, `source`), and non-empty `refs`; it must have
`static`. The `static` object requires `verdict`, `confidence`, `reason`,
`supporting`, `counter`, and `unknown`. Each entry requires `id`, `kind`
(`FACT`/`ASSUMPTION`), `statement`, `refs`, and `limitations`. `levels` is an
optional non-empty list of `L1`/`L2`/`L3`; `limitations` and `extensions` are
optional. Do not add unknown keys.

Static verdicts are exactly `CONFIRMED`, `LIKELY_TRUE`, `INCONCLUSIVE`,
`LIKELY_FALSE`, or `FALSE_POSITIVE`. Confidence is `HIGH`, `MEDIUM`, or `LOW`
and measures how well the cited evidence supports the stated conclusion; it
is not a probability. Give a concise reason and cite concrete evidence
identifiers/artifact references. Every claim in a statement must be traceable
to the source snapshot or explicitly marked as an assumption. Put file/line
citations in the statement or a saved excerpt rather than inventing them.

## State checkpoint and references

There are two deliberately separate envelopes:

1. the **evidence document** (`EVID-...`, source `version` string, citation
   `refs`) saved as an artifact;
2. the **state stage evidence mapping** created by `state.complete_stage`.
   It has a numeric `version`, a stage `fingerprint`, and `refs` that are
   workspace-relative artifact paths under the run directory.

After validating and saving the evidence document:

```python
state.complete_stage(
    run_state, "FIND-001", "static",
    refs=["findings/FIND-001/static/result.json"],
    evidence={"schema": "evidence.schema.json", "evidence_id": "EVID-001"},
    path=state_path,
)
```

`state.complete_stage` requires a current valid state fingerprint and at
least one non-empty ref; it stamps the stage version/fingerprint itself. Do
not pass the document's string `version` into the stage evidence mapping
(state's stamp is numeric). Do not alter evidence history; a rerun archives
the prior mapping. Before reusing static artifacts, call
`state.stage_is_reusable` with a validator that loads the file, validates the
evidence schema, and confirms its finding, stage, and version against this
snapshot. Check `state.branch_resolved` only for judge readiness; it never
turns a failed or skipped branch into evidence success.

## Failure handling and handoff

If the source or a required tool is unavailable, do not fabricate a verdict.
Record the gap in the static evidence limitations and checkpoint the stage as
a terminal limitation (`FAILED` or `SKIPPED`) with a non-blank `error`
limitation, or leave it `BLOCKED` when user action is needed. A `BLOCKED`
branch is awaiting the user, not a settled verdict. A limitation resolves
readiness for judge but is never reusable evidence and never confirmation.
An invalid/unknown environment or unverified isolation is `BLOCKED`; missing
authorization is `NEED_AUTHORIZATION` (a policy gate decision, not a stage
status you should invent).

Return only the static result and its limitations. The judge, not this role,
combines static and dynamic evidence. Apply retry limits through
`scheduler.record_attempt` (`agent`/`schema` defaults: two retries each; stop
on the same error twice without new evidence). After a successful retry call
`scheduler.record_success(ledger, kind)` to clear the consecutive-error
slots; it leaves attempts/rounds unchanged and never restores numeric
budget. `scheduler.retry_allowed` is a read-only preflight check of stored
history, not authorization obtained after observing a future error.
