# Portable quickstart

This package is the single `report-to-crash-verify` Skill entry, also called
`rtc` for its CLI. It is self-contained for Linux ARM64 (`arm64`) and Linux
x86_64 (`x64`) with glibc 2.28 or newer. It is not built for musl/Alpine,
Windows, or this release's paused macOS distribution; do not present another
platform's package as supported.

## Get and place the package

1. From the official GitHub Release, download
   `rtc-<version>-linux-arm64.tar.gz` or `rtc-<version>-linux-x64.tar.gz` for
   the machine's architecture, plus `SHA256SUMS`.
2. Verify provenance and then integrity as described in
   [`upgrade.md`](upgrade.md): verify the GitHub artifact attestation/Release
   first, then run `sha256sum -c SHA256SUMS` in the directory containing the
   downloaded archive and checksum file.
3. Extract the archive. It has one top-level `report-to-crash-verify/`
   directory containing `SKILL.md`, `bin/rtc`, `runtime/python/`, and the Skill
   resources. Place or link that whole directory in the host's skills directory
   according to the host's normal Skill discovery, then refresh/restart the host
   if it requires that. For DSH the default Skill location is
   `<dshHome>/skills/report-to-crash-verify/` (usually
   `~/.dsh/skills/report-to-crash-verify/`); consult the release notes for the
   hosts actually verified for this version.

**No installation script is needed.** The package is already assembled with
its isolated Python runtime and pinned dependencies. Do not run pip, uv,
`install.sh`, or a setup step for a portable package. The DSH real-host
acceptance target is documented in the release notes; Claude Code and Codex
remain compatibility targets and are not claimed verified until tested.

## Invoke `bin/rtc` from the skill root

Resolve the skill root (the directory that contains this package's `SKILL.md`
and `bin/rtc`). Invoke the bundled launcher by absolute path; do not rely on
the caller's current directory or a global `PATH` entry. The launcher locates
`runtime/python/` relative to itself and runs the bundled interpreter in
isolated mode. It never falls back to a system Python.

```bash
RTC="/absolute/path/to/report-to-crash-verify/bin/rtc"
PROJECT="/absolute/path/to/project"
"$RTC" init --project "$PROJECT"
# Set RUN to the run_id returned by init before running status.
"$RTC" status --project "$PROJECT" --run "$RUN"
```

Read the JSON result and save the exact `run_id` from `init`. Pass `--run "$RUN"`
on later commands. Add `--output /absolute/workspace` only when a workspace
separate from the default `<project>/.report-to-crash-verify` is intended;
the explicit output directory is used verbatim. `--project`, `--output`, and
`--run` are the common public options; detailed syntax is in
[`commands.md`](commands.md), and configuration precedence in
[`configuration.md`](configuration.md).

The package directory may be read-only. Keep runs, reports, project files,
and user configuration outside it. When the filesystem supports it, mount or
copy the skill directory read-only for normal use.

## First conversation and first run

- If the user only names the Skill or asks what it does, give a short
  adaptive guide and ask what report to review; do not dump a long menu.
- If the user makes a clear request, proceed directly. Start from an explicit
  report path and source root provided by the user. Use a report file in the
  current project only when clearly identified; use pasted report text only
  when no explicit file exists. Ask if the report, source root, or required
  source version is missing; never search the disk or invent a version.
- Record the review preference with `init` (`--mode auto` or `--mode interactive`;
  default `auto`). The host asks the questions; the CLI does not prompt.
- Explain that missing or ambiguous evidence becomes `UNRESOLVED`,
  `AMBIGUOUS`, `REVIEW_REQUIRED`, or `INCONCLUSIVE` as applicable, never a
  confirmation or false positive by default.
- For the basic parse/import → archive evidence → verdict → validate/report
  flow, follow `SKILL.md` and the phase references it names. Common first
  commands are `rtc import`, `rtc list`, `rtc show`, and `rtc status`.

## Language and error explanations

Reply in the user's conversational language. Keep the Skill instructions,
JSON fields, identifiers, status names, error codes, and exit codes unchanged.
For fixed human-readable explanations in English or `zh-CN`, including every
`rtc.ERROR_EXIT_CODES` code and an unknown-code fallback, consult
[`messages.json`](messages.json). A bare Skill name gets a short adaptive
guide; an explicit request proceeds without a menu. The catalog never grants
permission to execute anything.

## A developer source checkout (not a portable package)

If `bin/rtc` is absent, the directory is source code only: **it is not
a portable package**. Do not claim it has a bundled runtime or tell a beginner
to use system `python3`. For a deliberate developer/source-checkout run, use
the repository's Python environment (Python 3.11 or newer with the pinned
requirements from `requirements.txt`) and invoke
`skills/report-to-crash-verify/scripts/rtc.py` explicitly. This is only a
source checkout development path; dependencies and host changes need explicit
user authorization. On macOS this source path may be used by developers with
their own Python installation, but it is not a supported portable package or a
"copy and run" distribution.

Legacy installer-managed copies use a manifest and virtual environment and
must not be mixed with a portable package; see [`upgrade.md`](upgrade.md).

## Where to go next

- CLI syntax, record shapes, attribution, history, controller boundaries:
  [`commands.md`](commands.md)
- Modes, workspace, config, trust/fingerprint, DQM limits:
  [`configuration.md`](configuration.md)
- Reports, locale, redaction: [`reports.md`](reports.md)
- Failure recovery and exit codes: [`troubleshooting.md`](troubleshooting.md)
- Upgrade, rollback, legacy installations: [`upgrade.md`](upgrade.md)
