# Reports, localization, and publication safety

Load this page when the user asks to export, view, regenerate, or localize a
report. The full projection, allowlist, escape, and freshness contract remains
in [`report-generation.md`](report-generation.md); this page routes the common
workflow without replacing it.

## Generate and locate reports

Run `rtc report` after validation:

```bash
"$RTC" report --project "$PROJECT" --run "$RUN"
"$RTC" report --project "$PROJECT" --run "$RUN" --locale zh-CN
```

`rtc report` is validate-first. An integrity error refuses export. It projects
validated state into one complete allowlisted row list and writes, relative to
`runs/<run-id>/`:

- `reports/summary.json`
- `reports/summary.md`
- `reports/summary.html` (self-contained offline HTML)
- `reports/manifest.json`

The CLI stdout is the same single JSON envelope as every command. Its `data`
includes counts, digests, `changed`, `state_changed`, generated `artifacts`,
and the manifest reference/digest. A report can be regenerated after recovery
or invalidation as truthful incomplete rows; it never reruns review, changes
evidence/verdict bytes, or writes attribution records. Repeating with unchanged
inputs is idempotent (`changed: false`, `state_changed: false`).

## Locale and localized artifacts

`--locale` accepts `en` (default) or `zh-CN`; it affects report rendering only,
not verdicts, machine fields, record ids, status codes, or exit codes. With
`--locale zh-CN`, the report writes a localized summary and detail pages per
finding as declared in `data.localized_artifacts`. The references in
`localized_artifacts` are relative to the run directory, for example:

```text
reports/summary.zh-CN.html
```

Resolve each reference against `runs/<run-id>/` (or `--output`'s
`runs/<run-id>/` when using an explicit workspace) and verify it exists. The
manifest records its digest; `rtc validate` recomputes localized outputs and
rejects stale or tampered pages. Never describe the JSON return value as an
absolute path. Report display language is separate from the conversational
language used with the user.

## Redaction is caller responsibility

Default rows omit report prose especially free-text descriptions, raw report
text, logs, evidence prose, and imported snapshots. `--include-description`
is an **explicit caller opt-in** attesting that the finding description is
safe to publish; it does not sanitize or scan. Titles, paths, source refs,
descriptions, and reviewer-selected stack excerpts still require publication
safety review before invoking the CLI. Validation and renderer escaping are
not redaction; the renderer's `[redacted raw log]` replacement is only a
key-name guard, **not a sanitizer**.

The single narrow raw-log exception is an optional `crash_stack` excerpt on a
current trusted final `CONFIRMED` finding: exact reviewed sanitizer
`ERROR`/`SUMMARY` lines, bounded frames, and (for new `head10-tail10-v1`
records) reviewed source annotations with issue type and resolved
function/`file:line` positions from its bound primary dynamic record, at most
16 KiB of raw excerpt. New public rows show at most the first 10 and last 10
frames with their `head10-tail10-public-v1` view; legacy archives retain the
read-only `head20-v1` view. It is never derived by report log scanning or
symbolization, and is absent for incomplete rows, other verdicts, or
controls; its absence is not a negative verdict. All other raw logs, evidence
prose, and snapshots remain excluded.

`rtc report` always renders the full run from the complete allowlisted rows.
Never pass a filtered UI subset back to the renderer or CLI, and never
hand-edit report artifacts to bypass freshness. Template or attribution
changes can make old artifacts stale; regenerate with `rtc report`.

## Offline HTML and browser honesty

The HTML is one offline document with inline assets and no network endpoints;
untrusted values are escaped or displayed as data. It is not a sanitizer and
does not make the review verdict for the user. The automated suite launches
no browser; a manual browser acceptance run is **NOT_RUN** and is not recorded
by the CLI. Do not claim browser verification or manual visual acceptance.
Report limitations, incomplete rows, duplicates, conflicts, and unresolved
gaps truthfully; do not imply missing evidence is a false positive.
