# Draft: ship a self-contained Linux Skill for v0.5.0-rc.1

**Base:** `main` · **Head:** `feature/v0.5.0-portable` · **Review snapshot:** `3950a82` → `cdea465`.
**Request:** review only. Do not merge, tag, publish, or change repository settings.

## Why and what changes

Linux users can run `bin/rtc` without provisioning Python, pip, uv, or a virtual environment. Each architecture has one movable Skill directory with CPython 3.14.11, the standard library, pip, six locked dependencies and offline license information. Only Linux ARM64 and x64 with glibc 2.28+ are targeted. No Windows, musl or macOS binaries are proposed.

- Keep user workspaces separate from the program. Reject legacy installer and portable build version mismatches. Update checks are offline by default; no automatic replacement or data migration.
- Include bilingual guidance, 54 license/credit files and a build-specific source access section. The archive checker validates the section independently of the builder.
- Build and test on native GitHub runners. Attest the two archives and `SHA256SUMS` together. This workflow does not publish a Release.

## Evidence for `cdea465`

- [Native Linux build and Rocky 8 smoke tests](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027246): both architectures passed. All three downloaded assets matched the [SLSA provenance](https://github.com/kwins666/ReportToCrashVerify/attestations/86594270). Both notices matched all five cached source archives.
- [Offline matrix](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51709027204): Python 3.11 and 3.14 each ran 1,586 tests, with two skipped per environment.
- Earlier ARM64 DSH discovery and relocation checks used `6659158`, not this build. The driver called the CLI directly. The RC → simulated stable → RC rehearsal was not a real Release upgrade. See the [acceptance record](acceptance-v0.5.md) for exact scopes and hashes.

## Changes requested before merge

- [ ] **High — stop on failed verification or an occupied destination.** The [English](../README.md#L14-L47) and [Chinese](../README.zh-CN.md#L14-L46) quick starts still reach extraction in both cases. Move the warning before the commands. Verify Release membership and provenance for the archives and checksum file before checking bytes. Stop on any failure; refuse existing directories and links, including dangling links. Align both usage guides. Test copied snippets in isolated homes: failed checks and occupied paths must not call extraction; a verified fresh install must work.
- [ ] **Medium — check the whole input contract before fetching.** Add `python3 -B tools/check_portable_inputs.py --contract-only` to the [release matrix](../.github/workflows/release-build.yml#L50-L70). Assert the step runs before fetch and that direct dependency drift stops the build. The current contract passes, but an independently triggered build should not depend on a separate offline run. Reconcile stale runner and notice status wording without marking license review complete.

## Follow-up before changing runtime or version

- [ ] [Installed preflight](../tools/portable_update.py#L41-L50) reuses the [current build's exact runtime checks](../tools/check_portable_archive.py#L397-L417). A future runtime change may reject the old installation before an update can be checked. Test an explicitly supported prior runtime against a new candidate; keep strict checks for the candidate. No cross-runtime claim for this RC.
- [ ] [Legacy](../tests/test_installer.py#L110-L120) and [stable rehearsal](../tests/test_portable_update.py#L13-L25) fixtures replace a literal RC version. Set and assert the intended fixture versions independently of the live checkout before the next version bump.

## Separate release gates

Keep `third_party_notices_complete=false` pending [source and license review](portable-licensing-v0.5.md). Disclose missing PyPI provenance for the two Linux PyYAML wheels. Finish authorized bilingual model and real-host upgrade tests; Claude Code and Codex remain unverified. Rebuild from the approved release commit, verify immutable Release settings and published assets separately, and obtain explicit approval for each publishing step. Do not reuse branch hashes. If an upgrade fails, restore the previous program directory without rewriting external data; preserve original `0.2.0` reports that return `REPORT_STALE`.
