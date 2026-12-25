# v0.5.0-rc.1 — preview notes (unreleased)

This is a draft, not a download announcement. `v0.4.0` remains the stable
release. The [acceptance record](acceptance-v0.5.md) identifies the exact
branch builds tested. Do not use their hashes for a future Release.

## What changes

Choose `linux-arm64` for aarch64 or `linux-x64` for x86_64, with glibc 2.28+.
There is no Windows, musl/Alpine or macOS prebuilt package. The single
`report-to-crash-verify/` directory includes `bin/rtc`, CPython 3.14.11,
the standard library, pip and six locked dependencies. Normal use needs no
system Python, installer, package download or background update service.

After publication, use the [English guide](usage.md) or [中文指南](usage.zh-CN.md)
to verify and extract the matching package. Keep projects and reports outside
the Skill. Never overwrite an installer-managed copy. Back up the old package
and restore it if the new one fails. New runs record `0.5.0-rc.1`; upgrading
does not migrate past runs. DQM remains experimental and off by default.

An existing `v0.2.0` report may fail `validate` with `REPORT_STALE` because
the renderer has changed. Preserve the original and check it with the matching
version. `report` is a writer, not a read-only compatibility test. For legacy
installation or upgrade use the matching legacy checkout, not portable source.

## Verification and limits

The release supplies `rtc-0.5.0-rc.1-linux-arm64.tar.gz`,
`rtc-0.5.0-rc.1-linux-x64.tar.gz`, `SHA256SUMS`,
`rtc-0.5.0-rc.1-source-kit.tar.gz` and
`rtc-0.5.0-rc.1-source-kit.tar.gz.sha256`. `SHA256SUMS` covers only the two
installable archives; the optional source backup kit has its own sidecar and
is not needed for installation. Verify the immutable
Release, each downloaded asset's release association and the build attestations
against the intended repository, workflow and independently confirmed commit
before checking the hashes. Stop if any check is unavailable or fails. The
[branch build at `99e46c9`](https://github.com/kwins666/ReportToCrashVerify/actions/runs/51748800955)
passed native offline Rocky 8 tests for both architectures and has
[build provenance](https://github.com/kwins666/ReportToCrashVerify/attestations/86665855)
for all five supplied files. That does not establish Release immutability or host acceptance.

The earlier four-platform inventory found no PyPI provenance for four
PyYAML 6.0.5 cp314 wheels, including the two Linux wheels. Locked hashes and
our final artifact attestations do not establish upstream wheel provenance.
The package includes `THIRD_PARTY_NOTICES` and 54 license/credit files;
[license review](portable-licensing-v0.5.md) is pending and not certified;
engineering review (PENDING) and legal review (NOT_OBTAINED) are separate
records in the [two-track review record](license-review-record-v0.5.md).
Both Linux `_dbm` extensions contain Berkeley DB 6.0.19. New builds include
the RTC commit link and [source retrieval instructions](portable-source-access-v0.5.md)
in section 5 of `THIRD_PARTY_NOTICES`, with an optional backup kit and
SHA-256 checks. Both downloaded archives passed these source checks.
Distribution remains blocked pending review of source coverage, availability
and the final packages. No source download is required to use the Skill.

On the earlier `6659158` build, DSH 0.3.0-rc.5 on Linux ARM64 discovered and loaded the Skill from both
user and project roots. Removing the Skill preserved external run data.
The test driver invoked the CLI directly; bilingual model requests stopped
before inference because the isolated profile lacked credentials. Full DSH
acceptance remains pending. Claude Code and Codex are untested
compatibility targets. Do not promote to stable until the real host lifecycle,
actual Release downloads and all [release gates](portable-release-trust-v0.5.md)
are verified. Tagging and publishing require separate approval.
