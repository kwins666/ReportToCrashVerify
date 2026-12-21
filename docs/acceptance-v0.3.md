# v0.3 offline remediation acceptance status (2026-12-20)

Status: **offline remediation evidence only; not a released v0.3 and not
approval for real execution.** This record closes the 13 findings from the
2026-12-20 independent v0.3 review with offline regression evidence. It does
not replace the real Docker, controller, installation, browser or
fresh-session gates below.

> **2026-12-21 scope update:** the offline 13-finding record below is retained
> as the historical 2026-12-20 baseline. A separately authorized developer-side
> [case-001 debug-ASan and attribution follow-up](acceptance-v0.3-case001.md)
> is now recorded. It changes neither the no-release decision nor the remaining
> NOT_RUN gates.

## Baseline and result

- Reviewed baseline: `93d6cb5`; reviewed report: six P0 findings (01–06) and
  seven P1 findings (07–13).
- Acceptance code head on `feature/v0.3-docker-validation`: `5d94cfe`.
  The tree was clean before adding this documentation-only record.
- All 13 findings have the regression evidence listed below. All engineering
  tests are synthetic/offline; none is a real vulnerability reproduction or a
  real daemon acceptance run.
- No v0.3 tag or release was created. The v0.2.0 tag and PR #2 are unchanged.

## Reproduced environment and command

- Date: 2026-12-20, Asia/Shanghai. Host: macOS 26.4 arm64
  (Darwin 25.4.0 arm64). Interpreter: CPython 3.14.10 at
  `.venv/bin/python` in the worktree.
- Working tree: `.worktrees/v0.3-docker-validation`, branch
  `feature/v0.3-docker-validation`, at acceptance code head `5d94cfe`.
- Command, run at that code head:

```bash
PYTHONDONTWRITEBYTECODE=1 \
PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts" \
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
```

- Exit code: **0**. Result: **Ran 1126 tests in 169.708s — OK
  (skipped=1)**.
- Only skip:
  `test_cli_runs.SharedOutputTests.test_distinct_nfc_and_nfd_directories_do_not_share_identity`
  — `filesystem normalizes NFC and NFD directory names`. The host
  filesystem normalizes these spellings, so separate-name identity is not
  verified here and the skip is not counted as a pass.
- `git diff --check 93d6cb5...HEAD` at `5d94cfe`: exit code **0**.
  `git status -sb` showed only the clean branch line before this documentation
  change. No local path, temporary artifact, real HOME data or source copy is
  included in this record.

## Finding closure — offline evidence

| Finding | Remediation commit(s) | Offline regression evidence and actual path exercised |
|---|---|---|
| 01 Final-verdict write lock | `ef74195`, `6ccf7b1` | `test_cli_resume`: the workspace lock is observed held when `_save_final_verdict` writes; two concurrent verdict processes both become `FINAL` without losing either state update; an injected state-save failure preserves the other completed Finding and a post-write failure restores state and removes the failed verdict. |
| 02 Persisted attempt identity and recovery | `377df76` | `test_execution_jobs`, `test_execution_recovery`: a real `submit` → simulated-create interruption leaves recovery pending; a fresh instance reclaims the actually recorded container without create/start or replay, while missing/wrong ownership stays pending and never removes anything. Durable terminal confirmation is required before a journal is cleared. |
| 03 Trusted clock and cumulative deadline | `7f7cb78` | `test_execution_jobs`, `test_docker_contract`: preparation/build crossing a deadline prevents the next test or retry; missing, invalid, rolled-back or failing clocks grant no new work and use no submission-time fallback; remaining trusted timeout is carried across attempts. |
| 04 Verified shared-workspace capacity | `853a5a4` | `test_docker_contract`, `test_execution_jobs`: missing verified capacity/provider or mount identity blocks before create; shared plus temporary space at the exact limit is allowed, one byte over or revoked/reduced capacity blocks the next step; provider delays are rechecked before create/start. |
| 05 Project-level single active slot | `42f004f` | `test_execution_jobs`, `test_execution_recovery`, `test_docker_contract`: two managers for the same project across runs allow at most one active job while different projects proceed independently; unfinished cleanup, cancellation, stale generations and restart reconciliation hold/release the trusted slot correctly. |
| 06 Sent/unknown receipt distinction | `6bb0750` | `test_execution_jobs`, `test_docker_contract`: connection refusal is reported unsent, while disconnect after acceptance is explicit unknown; truncated or mismatched replies are never success, and the unknown path submits exactly once and requires reconciliation. |
| 07 Resume exposes pending and malformed journals | `bc90e61`, `bb941e8` | `test_cli_resume`, `test_execution_recovery`: a valid BUILDING journal exposes pending work on each read-only resume; malformed journals report an explicit error; absent journals retain the legacy shape; budget and evidence do not change. A real CLI subprocess also runs the recovery scan without importing controller-heavy dependencies. |
| 08 Journal-failure terminal cleanup | `f6f6262` | `test_execution_jobs`: injected BUILDING and TESTING journal-write failures finalize and wake all waiters within a bounded time; unconfirmed cleanup keeps ownership blocked, while the earlier PREPARING fast-denial behavior remains unchanged. |
| 09 Legacy verdict without history | `ac0541b` | `test_cli_resume`: a fixture produced by the actual `2af9f7e` CLI, not a re-resolved imitation, lacks `history_binding`; current validate/resume stay valid and verdict bytes are unchanged. Relevant explicitly bound history makes it stale without rewriting the old bytes. |
| 10 Finding-scoped, verified history dependencies | `ce55c18` | `test_cli_history`, `test_cli_review`, `test_cli_resume`: a separate versioned `history-bindings.json` plus explicit `rtc history bind` ties ordered records to one Finding and real evidence basis, with no change to history-record format (design option A was user-confirmed). Two Findings depend on different records; unrelated history has no effect; version/source/environment/configuration mismatches are incomparable; corrupt, null, dangling or fabricated bindings report errors rather than becoming empty. Verdict/recompute/report and Chinese dimensions use the same selection, and history never becomes current dynamic evidence. |
| 11 Non-empty localized report freshness | `e4523b8` | `test_cli_resume` `test_nonempty_zh_is_fresh`: after a complete Finding, `report --locale zh-CN` is immediately valid. Localized bytes are cached and artifact errors preserved; `test_zreport_zh` (coverage committed with the following rollback commit) confirms changed summary/detail templates both yield `REPORT_STALE`, and empty/multiline reports remain fresh. |
| 12 Localized-page report rollback | `5d94cfe` | `test_zreport_zh`: injected second detail-page write failure and post-save state failure restore the full directory bytes. Snapshot covers base artifacts, new localized pages and old valid-manifest managed pages; new pages use `_write_regular`; manifest then state commit last. zh↔en removes only old managed pages and keeps `USER.html`/user notes; a tampered old manifest fails the `report.*` validation trust prerequisite and cannot authorize deleting a user file. |
| 13 Controller reply/request identity | `6bb0750` | `test_execution_jobs`, `test_docker_contract`: replies are checked against operation/run/plan/Finding identity; a success reply with missing or mismatched identity is not adopted; disconnect after acceptance remains unknown and reconciliation cannot turn it into a duplicate submit. |

## NOT_RUN or still partial — do not claim as delivered

| Area | Status and limit |
|---|---|
| Real Docker daemon, rootless isolation, mounts, UID mapping and cleanup | **NOT_RUN**: fake runners and simulators only. |
| Real CMake/CTest through a deployed controller | **NOT_RUN**: no deployed controller server or authenticated execution entry. |
| Actual ASan/UBSan/LSan run and coverage collection from a real target | **NOT_RUN**: fixed-format fixtures only. |
| Live daemon/controller acceptance of attempt recovery, project slots, shared quota and trusted clocks | **NOT_RUN**: offline simulated/recovery evidence only; no live daemon or service was contacted. |
| Historical evidence in Judge reasoning | **PARTIAL**: explicit finding-scoped bindings now control freshness and the report's historical-evidence dimension; history records are not additional independent-review evidence and a historical success cannot alter this run's `SKIPPED` or other current evidence. |
| Full seven-dimension Judge derivation | **PARTIAL**: the seven-dimension report projection exists; it summarizes the existing final verdict rather than being a new Judge rule engine. |
| Native PDF export | **NOT_RUN**: browser print/“save as PDF” is only described. |
| Manual browser, fresh-session v0.3 acceptance, blind-agent testing | **NOT_RUN**. |
| Real-HOME installation, dependency preparation, network, push or release | **NOT_RUN**: no dependency fetch, network operation, installer acceptance, push or release was performed for this record. |
| NFC/NFD directory-identity case on this host | **SKIPPED**, not passed: host filesystem normalizes the names; the test explicitly records this limitation. |

## Decision

The 13 review findings are closed only at the offline regression level and the
complete suite is green. This record supports submitting a **separate
next-stage real-validation authorization application**; it is not approval
for that stage and does not start it. Real Docker/network/installation and
release gates remain open until separately authorized and evidenced. No
real acceptance run or v0.3 release is claimed here.
