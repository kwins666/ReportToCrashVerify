# Troubleshooting and failure boundaries

Load this page when a command fails, the Skill is not found, or an outcome is
unclear. Always inspect the single JSON envelope (`success`, `data`,
`warnings`, `errors`) and the process exit code before interpreting prose.

## First checks

1. Are you inside the extracted Skill root (the directory containing
   `SKILL.md` and `bin/rtc`)? Invoke `bin/rtc` by absolute path. Do not run
   `bin/rtc` through a symlink or copy just the launcher without the package.
2. Is the package the right Linux archive and architecture (Linux ARM64 or
   Linux x86_64, glibc 2.28 or newer)? macOS, Windows, musl/Alpine, and
   non-matching architecture packages are not supported by this portable
   release.
3. Does `runtime/python/` exist inside the package and is `bin/rtc` executable?
   If not, the download/extraction is incomplete or this is source only; do not
   borrow a system Python and never fall back to an unverified interpreter.
4. Is the filesystem read-only where expected? The package itself may be
   read-only. Runs, reports, and mutable project data must be under a writable
   project or explicit workspace, outside the package directory.

The launcher never performs network package installation, never mutates the
package, and never searches for another installed copy or virtual environment.
The normal tool runs offline; do not fetch dependencies or download files to
work around a launch failure without explicit user authorization and a verified
source. Legacy installer-managed copies have separate diagnostics in
[`upgrade.md`](upgrade.md).

## Decode failures by exit code and envelope

An `exit 2` is invalid arguments; an `exit 3` is a state conflict, missing
material, or integrity failure; an `exit 4` is an I/O failure. Use the table
below and inspect `errors` before retrying.

| Exit | Stable code(s) / meaning | What to do |
|---:|---|---|
| `0` | `success` may be true for a valid business result that is not confirmation | Read `data.status`/`verdict`/`errors`; do not treat `REVIEW_REQUIRED`, `INCONCLUSIVE`, `UNRESOLVED`, or `PENDING` as evidence of a vulnerability or as a crash. |
| `1` | `INTERNAL_ERROR` (fixed short message) | Preserve the output; do not echo secrets or raw report text. Report the failure; do not fabricate a successful result or bypass validation. |
| `2` | `BAD_ARGUMENTS` | Exit 2 means the command line or input argument is invalid; fix the invocation. Check the actual option names in [`commands.md`](commands.md) rather than inventing flags. |
| `3` | `STATE_CONFLICT` or `MISSING_MATERIAL`; `validate` integrity failure | Stop and inspect `errors` and `data.errors`; do not overwrite archives/state. Missing evidence or inputs stay missing; state conflicts need explicit recovery or user direction. |
| `4` | `IO_ERROR` | Likely an unwritable, missing, unsafe, or read-only output/workspace path. Use a writable location outside the package and check the explicit `--output` rules in [`configuration.md`](configuration.md); never claim partial writes succeeded. |

A failure may be a deliberate safety result. Do not retry blindly, suppress
errors, lower a gate, or use direct filesystem writes to manufacture a pass.

## Common issues

### `bin/rtc` missing, wrong host, or permission failure

If `bin/rtc` is missing, this is not a portable package (for example a source
checkout); follow the source-checkout note in [`quickstart.md`](quickstart.md).
If a file was extracted without executable permission, re-extract the verified
archive rather than chmod-ing a guessed file. If the machine is macOS, Windows,
musl-based, or a different architecture, stop: this release does not provide a
supported package for it. Never substitute system Python, pip, uv, or a
different Skill installation.

### Missing input, report version, or readiness

`PARTIAL` findings have gaps; `AMBIGUOUS` items pause for clarification;
`UNRESOLVED` findings are retained and skipped. SARIF findings remain `PARTIAL`
with `version: null` while no caller-supplied source version option exists;
do not fabricate a version or archive evidence against it. Ask the user for a
missing report, source root, or required source version. Never search the disk
or fill gaps by inference.

### `REVIEW_REQUIRED`, `INCONCLUSIVE`, or `UNRESOLVED` evidence

These are conservative outcomes, not process bugs. A missing branch or
unresolved conflict can leave `REVIEW_REQUIRED` with no `verdict.json`; that is
a valid business result. At most one genuinely independent review can be
archived. After it, an unresolved trigger stays `INCONCLUSIVE` with reasons and
missing information. Missing or zero-byte logs mean do not claim execution;
propose a `limitation` record instead. Do not retry to seek a confirmation or
call a same-context re-check independent. See
[`evidence-review.md`](evidence-review.md) and
[`verdict-rules.md`](verdict-rules.md).

### Stale baseline (`STATE_BASELINE_STALE`) or integer/evidence mismatch

A bound git baseline changed or evidence versions do not match. Use read-only
`rtc validate` to see concrete errors, then `rtc resume` for explicit recovery
or regenerate the dependent review as appropriate. Do not hand-edit archives,
manifests, state, or old verdict files to force freshness. Unbound runs make no
freshness claim. See [`configuration.md`](configuration.md) and
[`report-generation.md`](report-generation.md).

### `IO_ERROR` on init or report

Check that `--output DIR` is writable and is not the source root or one of its
ancestors, and that the default workspace `<project>/.report-to-crash-verify`
is usable. A read-only package is expected; a read-only output directory should
fail with `IO_ERROR` and no partial artifacts. Do not chmod the package or copy
state to an unvalidated location.

### Controller or plan request unavailable

`rtc plan` stores a data-only plan; it never executes tests. `rtc execute` and
`rtc cancel` are controller requests. This repository has no deployed trusted
service in the portable Skill, so an absent endpoint yields a structured
unavailable result (for example `CONTROLLER_UNAVAILABLE`). Do not
it as executed, do not fall back to local execution, and do not
claim Docker/sandbox/coverage evidence. See
[`commands.md`](commands.md) and [`upgrade.md`](upgrade.md).

### Legacy host checks show `not_verified`

For a legacy installer-managed copy, `--doctor` only checks files on disk and
never launches DSH. It cannot establish that a running host session loaded the
Skill; the recorded state is `host_loaded: not_verified`. Portable packages do
not use that manifest or virtual environment. Do not present `--doctor`
success as proof of host-session discovery; see [`upgrade.md`](upgrade.md).

### Report or browser output

If a report is stale, use `rtc validate` and then `rtc report` as documented in
[`reports.md`](reports.md); never publish a filtered subset or hand-edit HTML.
A manual browser acceptance run is **NOT_RUN** and not recorded by the CLI;
do not claim it. DQM v1 is experimental opt-in and its missing material remains
unknown, not passing.
