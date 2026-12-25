# Changelog

[Project overview](README.md) · [User guide](docs/usage.md) · [Git tags](https://github.com/kwins666/ReportToCrashVerify/tags)

The v0.3 and v0.4 headings group changes since `v0.2.0` by development milestone.

## v0.5.0-rc.1 — Unreleased

- Linux ARM64 and x64 portable archives target glibc 2.28 or newer. Each
  ships a relocatable launcher, CPython 3.14.11, locked packages and notices.
  No macOS prebuilt archive, Windows or musl support in this candidate.
- Shorter Skill entry, bilingual guides and error explanations. New runs
  record `0.5.0-rc.1`; existing run versions and legacy ownership are preserved.
- Offline by default. The optional source-side preflight can query stable
  releases on request; it never installs or replaces a package.
- The explicit host-authorized fuzz-driver helper adds an opt-in
  `--backend local` for trusted hosts without Docker. Docker remains the
  default; local runs record `isolation.verified: false`, resource limits and
  limitations, and never fall back automatically from Docker.
- Optional third-party source backup kit and sidecar accompany the two
  portable archives and `SHA256SUMS` in the release contract. The six-source
  kit includes the pinned certifi tag tooling; its review remains pending and
  it is not needed for installation.
- See [candidate notes](docs/release-v0.5.md) for test scope, pending host
  acceptance, verification requirements and the PyYAML provenance gap.

## v0.4.0 — 2026-12-23

### Version compatibility

- New runs record `0.4.0` for both the CLI and Skill. This product version
  does not change the run format or enable DQM by default. Chinese summaries
  use the recorded CLI version. Runs recorded as `0.2.0` retain the historical
  `v0.3` Chinese heading, and `0.4.0-rc.1` runs retain `v0.4.0-rc.1`, so
  existing report bytes still validate.
- The `0.4.0` installer can check, upgrade or uninstall owned `0.2.0` and
  `0.4.0-rc.1` installations with the supported manifest schema, in addition to
  `0.4.0`. A read-only check does not upgrade the manifest. After upgrading,
  use the `0.4.0` installer to uninstall; older installers reject newer
  manifests. Unknown versions remain unsupported.

### Licensing

- Adopted the [Apache License, Version 2.0](LICENSE) for the project's original
  code and documentation. The standalone Skill also includes the license and
  [attribution notice](NOTICE).

### v0.4 — Experimental optional evidence quality checks

- New runs can opt into experimental `dqm-v1`. The policy checks the evidence package and
  records the quality profile, eligibility and reasons separately from the
  finding's verdict. Existing runs are not automatically migrated.
- The input digest covers archived artifacts, including logs cited only by
  nested references. In a pinned run, replacing evidence makes the previous
  review stale. The archive retains it for later inspection.
- JSON, Markdown, English HTML and Chinese HTML reports include the quality
  summary when available. Missing evidence is listed in `missing_info`.

**Upgrade note:** Early trial verdicts may use a different digest. Keep a copy
before following the [migration notes](docs/quality-acceptance-v0.4.md#12-预发布运行绑定算法的迁移).
Do not assume a validation error is just a digest change.

**Experimental DQM limits:** The full calibration failed. The targeted follow-up passed
three cases, not the full set. See the [trial summary](docs/release-v0.4.md)
and [historical case review](docs/quality-pilot-case001.md).

### v0.3 — Review history and recovery

- Added source snapshots, attribution review records and a bounded report
  view of recorded diagnostic excerpts. See [acceptance status](docs/acceptance-v0.3.md).
- Added a separate development controller with cancellation and recovery for
  interrupted jobs. Its [fixture results](docs/local-controller.md) do not
  establish production isolation or complete artifact collection.

## [v0.2.0](https://github.com/kwins666/ReportToCrashVerify/tree/v0.2.0)

- Added the CLI review workflow, a DSH installation adapter and a synthetic
  pilot covering import, evidence handling, verdicts and reports.
- [Fresh-session acceptance and limitations](docs/acceptance-v0.2-curl.md)

## [v0.1.0](https://github.com/kwins666/ReportToCrashVerify/tree/v0.1.0)

- Initial offline Python modules for report intake, evidence review, decision
  rules, saved state and report rendering. See the [original design](docs/design.md).
