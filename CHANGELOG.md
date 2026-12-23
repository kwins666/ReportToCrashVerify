# Changelog

[Project overview](README.md) · [User guide](docs/usage.md) · [Git tags](https://github.com/kwins666/ReportToCrashVerify/tags)

This log distinguishes work on `main` from tagged versions. The v0.3 and v0.4
headings below identify development milestones, not published releases.

## Unreleased

### Licensing

- Adopted the [Apache License, Version 2.0](LICENSE) for the project's original
  code and documentation. The standalone Skill also includes the license and
  [attribution notice](NOTICE).

### v0.4 — Optional evidence quality checks

- New runs can opt into `dqm-v1`. The policy checks the evidence package and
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

**Trial limits:** The full calibration failed. The targeted follow-up passed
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
