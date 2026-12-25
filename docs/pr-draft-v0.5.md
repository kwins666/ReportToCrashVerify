# Draft: ship a self-contained Linux Skill for v0.5.0-rc.1

**Base:** `main` · **Head:** `feature/v0.5.0-portable` · **Tested candidate:** `99e46c9`.
**Request:** review only. Do not merge, tag, publish, or change repository settings.

## Why and what changes

Linux users can run `bin/rtc` without provisioning Python, pip, uv, or a virtual environment. Each architecture has one movable Skill directory with CPython 3.14.11, the standard library, pip, six locked dependencies and offline license information. Only Linux ARM64 and x64 with glibc 2.28+ are targeted. No Windows, musl or macOS binaries are proposed.

- Keep user workspaces separate from the program. Reject legacy installer and portable build version mismatches. Update checks are offline by default; no automatic replacement or data migration.
- Include bilingual guidance, 54 license/credit files and a build-specific source access section. The archive checker validates the section independently of the builder.
- Build and test on native GitHub runners. Attest both portable archives, `SHA256SUMS`, the optional source backup kit and its separate sidecar together. This workflow does not publish a Release.

## Evidence for `99e46c9`

- [Five-asset build and provenance](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800955): native ARM64/x64 builds and 16 Rocky 8 CLI calls each passed on glibc 2.28; the source-kit job fetched and verified six inputs, built/checked the backup archive, and finalize proved and verified all five files. The earlier `b75ef0d` attempt failed only at final verification because the step lacked `RTC_VERSION`; fixed and covered by a test in `99e46c9`.
- [Offline matrix](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800903): Python 3.11 and 3.14 each ran 1,609 tests, with two skipped per environment.
- All five rebuilt files matched the [SLSA provenance](https://github.com/kwins666/ReportToCrashVerify/attestations/86665855) subjects and passed `gh attestation verify`. Both portable archives passed structural checks with 54 mirrored licenses; the optional source kit verified six pinned source archives and finished with `review_status=pending`. See §8.4 of the acceptance record for exact sizes/hashes and completed-container checks.
- Earlier ARM64 DSH discovery and relocation checks used `6659158`, not this build. The driver called the CLI directly. The RC → simulated stable → RC rehearsal was not a real Release upgrade. See the [acceptance record](acceptance-v0.5.md) for exact scopes and hashes.

## Review findings addressed in `a99a918`

- [x] [English](../README.md#quick-start) and [Chinese](../README.zh-CN.md#快速开始) instructions verify all three assets, stop on failure, and stage outside the scan root without replacing existing entries. [Copied-block tests](../tests/test_portable_quickstart.py) use temporary homes and stub verification, not a published Release.
- [x] The [release matrix](../.github/workflows/release-build.yml#L64-L71) now runs `--contract-only` before fetching. The test covers direct dependency drift. Native runner evidence is recorded separately from outstanding license review and final Release verification.
- [x] [Installed preflight](../tools/portable_update.py#L41-L55) recognizes the reviewed schema-1 baseline when candidate pins change. New downloads still require the current pins. The test simulates a runtime refresh, not an actual future release.
- [x] [Version fixtures](../tests/version_fixture.py) assign and verify explicit legacy, candidate and stable versions in disposable copies independently of the live checkout.

Second-pass review found no new blockers in those changes. The candidate above includes the fixes. The subsequent documentation-only commit records the evidence; it is not the attested build commit. Reviewers: please check the installation failure paths, upgrade compatibility boundary and outstanding release gates.

## Follow-up: source backup kit and license review packet

- Added an offline-only `tools/source_kit.py` and ten tests for deterministic third-party source backup archives. It verifies fixed bytes, canonical metadata (including gzip trailer and owner checks) and `review_status=pending`, and never uploads or publishes. A six-source kit includes the certifi tag archive (`b60466c9…`) with its Makefile and `strip-non-ascii` tooling; deterministic rebuild, disconnected Linux verification, corruption and truncation rejection passed. See the [kit, channel and evidence](portable-source-kit-v0.5.md).
- The release contract now has exactly five assets: two portable archives, `SHA256SUMS` listing those two only, `rtc-<version>-source-kit.tar.gz` and its independent `.sha256`. The source-kit job fetches pinned sources and validates them; finalize checks all files and attests/verifies all five. Installation still needs only the matching archive, and no release upload, tag, or setting change has been made.
- Added a [two-track review record](license-review-record-v0.5.md). Engineering review (release owner: facts, artifacts, disclosure and delivery) and legal review (qualified counsel: applicability, source obligations and conditions) are separate tracks; neither substitutes for the other. Both are currently uncompleted (`PENDING` / `NOT_OBTAINED`) and `third_party_notices_complete` stays false. No legal conclusion is claimed.

## Separate release gates

Keep `third_party_notices_complete=false` while either [review track](license-review-record-v0.5.md) remains open (`PENDING` / `NOT_OBTAINED`). Engineering approval must not be written as legal approval. Disclose missing PyPI provenance for the two Linux PyYAML wheels. Finish authorized bilingual model and real-host upgrade tests; Claude Code and Codex remain unverified. Rebuild from the approved release commit, verify immutable Release settings and published assets separately, and obtain explicit approval for each publishing step. Do not reuse branch hashes. If an upgrade fails, restore the previous program directory without rewriting external data; preserve original `0.2.0` reports that return `REPORT_STALE`.
