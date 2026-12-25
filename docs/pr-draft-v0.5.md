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

## Review follow-up after `cdea465` (local changes, CI pending)

- [x] [English](../README.md#quick-start) and [Chinese](../README.zh-CN.md#快速开始) instructions verify all three assets, stop on failure, and stage outside the scan root without replacing existing entries. [Copied-block tests](../tests/test_portable_quickstart.py) use temporary homes and stub verification, not a published Release.
- [x] The [release matrix](../.github/workflows/release-build.yml#L64-L71) now runs `--contract-only` before fetching. The test covers direct dependency drift. Native runner evidence is recorded separately from outstanding license review and final Release verification.
- [x] [Installed preflight](../tools/portable_update.py#L41-L55) recognizes the reviewed schema-1 baseline when candidate pins change. New downloads still require the current pins. The test simulates a runtime refresh, not an actual future release.
- [x] [Version fixtures](../tests/version_fixture.py) assign and verify explicit legacy, candidate and stable versions in disposable copies independently of the live checkout.

Second-pass review found no new blockers in those changes. Before merging, rerun both native jobs and the offline matrix on the revised head, then verify the new artifacts. The links above are evidence for the earlier head only.

## Separate release gates

Keep `third_party_notices_complete=false` pending [source and license review](portable-licensing-v0.5.md). Disclose missing PyPI provenance for the two Linux PyYAML wheels. Finish authorized bilingual model and real-host upgrade tests; Claude Code and Codex remain unverified. Rebuild from the approved release commit, verify immutable Release settings and published assets separately, and obtain explicit approval for each publishing step. Do not reuse branch hashes. If an upgrade fails, restore the previous program directory without rewriting external data; preserve original `0.2.0` reports that return `REPORT_STALE`.
