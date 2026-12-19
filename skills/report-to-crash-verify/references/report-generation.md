# Report generation and publication

Load this reference after verdicts are recorded. Reports are deterministic
views of recorded data, not a place to infer a new verdict. The same
complete, validated row list must drive the JSON, Markdown, and HTML views.

## Artifacts and versions

Keep the run layout under
`.report-to-crash-verify/runs/<run-id>/`: `input/`, `manifest.json`,
`config.yaml`, `environment.json`, `state.json`, `logs/`,
`findings/<id>/finding.json`, `findings/<id>/static/result.json`,
`findings/<id>/dynamic/result.json`, `findings/<id>/verdict.json`,
`findings/<id>/report.md`, and `reports/summary.{md,json,html}`. Carry the run
ID, source/report version, environment, duration, and evidence versions so
each conclusion is traceable.

The state and report helpers do not auto-write `manifest.json`,
`config.yaml`, or `environment.json`; these are caller-owned files in the
documented artifact layout. Version constants are separate: state schema
`state.STATE_VERSION == 1`,
fingerprint version `state.FINGERPRINT_VERSION == 1`, policy config
`policy.CONFIG_VERSION == 1`, budget ledger `policy.LEDGER_VERSION == 1`, and
scheduler retry ledger `scheduler.RETRY_LEDGER_VERSION == 1`. Schemas declare
JSON Schema Draft 2020-12. Never mix evidence of different versions in one
report; invalidate stale evidence with `state.invalidate` and keep history.

## Safe rendering API

`report.render(rows, *, metadata=None)` accepts one **complete list** of record
mappings and returns exactly a dict with string keys `json`, `md`, and `html`.
It is offline and deterministic: no network, no execution, no remote
resources. It computes presentation summary counts and never computes a
verdict from `static_verdict`, `dynamic_verdict`, or any other field. The
static templates live in `templates/summary.html`, `templates/summary.md`, and
`templates/finding.md`; `report.render_finding(row)` renders the safe
single-finding Markdown detail view.

Input contract:

- `rows` is a list (not a tuple or mapping) of mappings. Every row needs a
  unique non-blank string `id` and non-blank `title`. `duplicate_of` is
  optional and must be `None` or a non-blank string.
- After all IDs are collected, every non-`None` `duplicate_of` must point to
  an existing **primary** row in the same full list whose own `duplicate_of`
  is `None`. Dangling targets, self references, chains, and cycles raise
  `ValueError` naming the row index. Duplicate links are not followed
  transitively.
- All nested values must be JSON-safe (string-keyed mappings, lists/tuples,
  finite numbers, booleans, `None`); strings must be valid UTF-8 and nesting
  is limited to 100 container levels. Invalid input names the row index.
- `final_verdict` and `confirmation_type` are optional. Missing, `None`,
  unknown, or wrongly typed values are not converted into a verdict.

The default JSON envelope is UTF-8 text with exactly top-level keys `summary`
and `rows` (sorted keys, two-space indentation, final newline). Optional
JSON-safe `metadata` (for example version, environment and elapsed time),
when supplied as a keyword, adds one top-level `metadata` key and a displayed
Metadata section; it never changes the default exact envelope. `rows` are the
canonical copies in input order. `summary` has exactly these keys:
`total_records`, `unique_primaries`, `duplicates`, `incomplete`,
`verdict_distribution`, and `confirmation_types`.
`verdict_distribution` has exact counts for the five final categories;
`confirmation_types` has exact counts for `STATIC_ONLY`, `DYNAMIC_ONLY`,
`BOTH`, and `NONE`. Only unique primaries contribute to the verdict
distribution and `incomplete`; duplicate rows have their own final verdict
ignored. Invariants are
`total_records == unique_primaries + duplicates` and
`unique_primaries == sum(verdict_distribution.values()) + incomplete`.
For `final_verdict`, a value counts only when it is an exact case-sensitive
category string; missing, `None`, `REVIEW`, lowercase, unknown, or non-string
values are incomplete and belong to no category. `confirmation_type` is
counted separately over unique primaries: only an exact recognized string is
counted, and missing/unrecognized/mistyped values are ignored there without
changing `incomplete`. Only the top-level `confirmation_type` is counted; a
`basis` field is never a fallback for counts, filters or the confirmation
label. `basis` may still be shown as its own detail-view field. `report.render`
does not read `verdict.json`: the caller projects a recorded verdict into
display rows by setting `final_verdict` from `verdict` and `confirmation_type`
from `basis`; counts and filters never fall back from `basis` to
`confirmation_type`. Missing, null and empty field values display as the
literal text `missing` in the Python and browser views.

The Markdown output is human-readable summary plus per-row detail, including
metadata/stat tables when metadata is supplied. Plain dynamic text is
HTML-escaped, markdown punctuation is escaped, line-leading block markers
(headings, blockquotes, list markers, thematic breaks and indented-code
prefixes) are escaped, newlines become character references, and bare
URL/email autolink candidates are neutralized inside renderer-created code
spans. The HTML output is one self-contained document rendered from the
static template, with inline CSS and one local inline JavaScript application.
Its chart is computed once from the complete rows: verdict bars count unique
primaries (all records; unaffected by filters), `Incomplete` is a separate
unique-primary bucket, and `Duplicates` is a separate record count. The table
caption states the default sort, ID ascending. The HTML contains chart bars,
controls, a per-finding detail panel, and the canonical JSON in exactly one escaped
`<script type="application/json" data-rows>` block from the template's one
`<!--DATA-->` slot. It loads no remote resources or network endpoints.
Untrusted values are written through text nodes (`textContent`/`createElement`),
never raw HTML or executable string evaluation. Report text is shown as text.

## Full-list rendering, filtering, and export

Validate and render the **complete** row list once. Any filtering, searching,
sorting, or export must operate on the already-validated rows:

```python
import json
from report import render

out = render(complete_rows)
payload = json.loads(out["json"])
export_rows = [row for row in payload["rows"] if row.get("final_verdict") == "CONFIRMED"]
```

Do the equivalent only inside the browser using the already-rendered complete
rows. Never pass a filtered subset back to `report.render`: its primary row
may be missing, leaving a `duplicate_of` reference dangling and the render
correctly rejected. The offline HTML now implements local filter, search,
sort, detail, reset and export controls against the complete embedded rows.
The open detail panel tracks its active finding id; filtering or sorting that
keeps the row visible rebinds `aria-expanded` on its new trigger, while
filtering the active row out closes the panel without focusing a detached
trigger. Detail focus restoration happens only for a connected trigger.
Its export is a local JSON download containing the selected complete rows, the
**original full-report summary**, and an explicit `subset` description of the
filters, sort, counts and ids. It preserves the original summary semantics
rather than recounting the subset, and appends a primary row when a selected
duplicate would otherwise leave its reference unresolved (`reference_closure_ids`).
Do not recompute counts from a filtered subset as if it were the full report.
The UI is statically tested; a manual browser acceptance run must be recorded
separately before claiming browser verification. No headless Chrome smoke run
is recorded either: the automated suite does not launch a browser.

## Redaction is the caller's responsibility

`report.render` is a presentation layer, not a secret sanitizer. Build public
display rows only after redacting secrets, personal data, raw logs, and
unsafe free text. In particular:

- At any depth, mapping keys normalized case-insensitively by removing
  spaces, hyphens, and underscores that match a known raw-log-like name are
  replaced by the fixed string `[redacted raw log]`. This includes `log`,
  `logs`, `raw_log`, `log_text`, `raw_output`, `stdout`, `stderr`, `trace`,
  `traceback`, `test_log`, `command_output`, and their plural/compound forms.
  This is key-name detection only, not content scanning.
- Generic `output`/`outputs` values are **kept** and must already be safe.
  Reference fields such as `log_ref`, `log_refs`, `source_ref`,
  `evidence_refs`, and `trace_ref` are kept verbatim and shown; their text
  must also be safe. Titles, descriptions, notes, reasons, and all other free
  text are not scanned for secrets and are rendered as supplied.
- Do not put raw logs in a public row at all. Link to a separately controlled
  log reference only after confirming the reference itself is safe to
  publish. The placeholder is a limited structural guard, not proof that the
  row is redacted. The browser UI's local export is not a redaction step.

## Final consistency checks

Before publishing, check that the same IDs and counts appear in all three
formats, duplicate references resolve in the full list, every conclusion
cites recorded evidence, every execution claim has durable logs, conflicts
and unresolved items are visible, and no evidence version was mixed. Record
the report's generated files under `reports/`; render is pure and does not
write files. Report the limitations of the run (for example no live test
service integration) rather than presenting missing work as complete.
