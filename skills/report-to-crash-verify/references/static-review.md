# Static evidence review

In command examples below, set `RTC="/absolute/path/to/report-to-crash-verify/bin/rtc"`
and invoke `"$RTC"`; never use a system `rtc` or legacy install manifest.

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

Return to the Orchestrator one standalone JSON evidence **record** with a
`static` review (do not write into the run workspace, hand-write run state,
or combine it with a dynamic branch). Validate it locally with
`intake.validate_document("evidence", record)` if desired; the Orchestrator
then archives it through the installed CLI as described in `SKILL.md`:

```bash
"$RTC" evidence FIND-001 --project "$PROJECT" --run "$RUN" --file static/record.json [--base-dir DIR]
```

The CLI re-validates the record against the finding and source version, opens
only referenced regular artifact files relative to the record directory or
`--base-dir`, and copies them into content-addressed archive blobs. Its
`data.id`/`record_ref`/`manifest_ref` are the traceable record identifiers;
never hand-write `record.json`, `manifest.json`, blobs, or `state.json`.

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

## Archive pins and replacement

The CLI keeps two deliberately separate concepts: the record's string source
`version` + citation `refs` (copied into blobs) and the state stage's
content-addressed pins (`record_id`, `record_kind`, `record_version`,
`record_sha256`, `manifest_sha256`, archive refs). Identical resubmission is
an idempotent no-op; changing bytes under an existing record id is
`STATE_CONFLICT`. To replace a branch, archive a new record id; the old pins
move to history and any stale verdict is retracted. In an unbound run these
pins authenticate content but do not prove source freshness; bind a real git
baseline on a pristine run with `rtc fingerprint bind` when freshness or
reuse across source changes matters. A bound run invalidates stale stages on
known changes. Low-level `state` helpers are maintainer/test APIs; the Skill
uses `rtc evidence`, `rtc verdict`, `rtc validate`, and `rtc resume`.

## Failure handling and handoff

If the source or a required tool is unavailable, do not fabricate a verdict.
Archive a `kind: "limitation"` record for branch `static` with status
`FAILED`, `SKIPPED`, or `BLOCKED`, a nonblank `reason`, and `gaps` through
`rtc evidence FIND-ID --file limitation.json`. A `BLOCKED` branch is awaiting
the user, not a settled verdict. A limitation resolves readiness for judge
but is never reusable evidence and never confirmation.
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
