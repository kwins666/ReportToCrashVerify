# v0.3 acceptance status (2026-12-20)

Status: **development checkpoint only; not a released v0.3.** Base `v0.2.0`;
the branch contains Task 1–12 foundations and the Task 13 smoke test below.

## Tested offline

- The complete offline suite was run with the worktree interpreter and
  `PYTHONPATH=skills/report-to-crash-verify/scripts`.
- Unit/contract coverage includes data-only plans, approval scopes and leases,
  budget/retry accounting, source snapshots, image cache identities, Docker
  command isolation simulation, shared project jobs, bounded diagnostics,
  historical evidence isolation, localized reports and recovery journals.
- `rtc report --locale zh-CN` creates `reports/summary.zh-CN.html` and one
  `reports/findings/FIND-###.html` per row; the manifest records their digests.
  The summary has a seven-dimension overview. `SKIPPED` is shown as “已跳过”.
- Existing English reports, schema v1 runs and the v0.2 offline flow remain
  compatible. Localized output is deterministic for identical state.

## NOT_RUN or incomplete — do not claim as delivered

| Area | Status |
|---|---|
| Real Docker daemon, rootless isolation, mounts, UID mapping and cleanup | **NOT_RUN**: fake runners/simulators only. |
| Real CMake/CTest run through a deployed controller | **NOT_RUN**: no deployed controller server or authenticated execution entry. |
| Actual ASan/UBSan/LSan run and coverage collection from a real target | **NOT_RUN**: fixed-format fixtures only. |
| Execution journal restart reconciliation | **INCOMPLETE**: journals and pending-work reports exist; no proven container-level reattachment after a fresh controller starts. |
| Historical evidence comparisons in verdict logic | **INCOMPLETE**: isolated import/list/validation exists; it does not yet change the Judge decision. |
| Full seven-dimension Judge derivation | **INCOMPLETE**: report projection is basic; several dimensions are not fully derived from persisted evidence. |
| Native PDF export | **NOT_RUN**: browser print/“save as PDF” is only described. |
| Manual browser, fresh-session v0.3 acceptance, blind-agent testing | **NOT_RUN**. |

No new real-HOME installation, Docker invocation, network preparation or
release was performed for v0.3. The v0.2.0 tag and PR #2 remain unchanged.
