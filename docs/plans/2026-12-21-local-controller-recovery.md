# Crash-Safe Local Controller Recovery Implementation Plan

> **For implementer:** Use `executing-plans` task-by-task. Steps use checkbox (`- [ ]`).

**Goal:** After a controller process is killed during a real test, the next controller startup completes an idempotent recovery transaction: owned resources are removed, a terminal `CANCELLED` job is durable, the ledger/lease are closed, the project slot is released, and only then is the recovery journal removed. No replacement container is ever created or started by recovery.

**Architecture:** Extend the `ExecutionJobs` recovery owner rather than orchestrate cleanup from the socket server. Refactor the proven recovery flow into a recover-and-finalize contract that retains the journal as the durable transaction coordinator until all settlement writes succeed. Reconstruct only a minimal truthful cancelled snapshot from the signed attempt record and immutable plan; never fabricate build/test outcomes or exit codes. Controller startup calls this contract for every pending journal and refuses to bind when any recovery remains incomplete.

**Tech stack:** Python 3.14, `unittest`, existing `ExecutionJobs`, `BudgetLedger`, `ApprovalAuthority`, `execution_journal`, `ExecutionRecovery` test harness, Docker only in the final authorized acceptance.

## Constraints and semantics

- Work on `feature/v0.3-local-controller` in `${PROJECT_ROOT}/.worktrees/v0.3-local-controller`. Preserve existing real evidence under root `bench/`; it is untracked and immutable.
- Do not weaken ownership, container-name/label, lock-identity, lease, budget or isolation checks. Recovery must never create/start a replacement container.
- Final recovered job: `status='CANCELLED'`, `code='CONTROLLER_INTERRUPTED'`, `ok=False`. Preserve proof of whether a real container started via `executed_real`; leave unavailable build/test output and exit codes absent/null rather than guessing.
- In both existing recovery and new finalization, journal is the last artifact removed. The existing public `recover(job_id)` behavior and tests remain supported; controller uses the new explicit recover-and-finalize path.
- Ledger: close any active attempt as `ABNORMAL`, then close the ledger as `CANCELED` without refunding used attempts. Authority: close the lease as `CANCELED` idempotently. Project slot: release only after the resources and terminal state are proven safe. Do not reset cumulative attempts/retries/usage.

- [ ] **Task 1: Make the recovery transaction resumable without changing existing `recover()` defaults**

  **Files:**
  - Modify: `skills/report-to-crash-verify/scripts/execution_jobs.py`
  - Modify: `tests/test_execution_recovery.py`

  Introduce a new public method on `ExecutionJobs` (name `recover_and_finalize(job_id, *, now)`), backed by an internal option on the existing recovery path so ownership checks, `_reconcile_verified_attempt`, workspace cleanup, attempt tombstones and plan validation are shared rather than copied. Existing `recover()` keeps its current result and early journal-clearing behavior for compatibility.

  For the new path, do **not** clear the journal or release the project slot inside the existing low-level helpers. Retain the durable journal after container/workspace cleanup and after `reconcile_attempt`. On every call, first re-read the signed attempt and journal and reskips Docker when the attempt is already `RECONCILED` / cleanup is `CLEAN` with remaining resources empty. A mismatched journal or ownership remains blocked without writes.

  Ensure `recover_and_finalize` can be called repeatedly after partial writes. It must be able to tell `NOT_STARTED`, `RECONCILED` and safely `ALREADY_FINAL` states from the signed attempt plus durable job file; a missing job file after a successful attempt reconcile must resume finalization rather than treating the job as unknown. Never release an unrelated slot merely because a denial result was returned.

  **Failing tests first:** with the existing fake recovery harness, interrupt during a build/test; call the new method once; assert the journal still exists until final settlement and that a fresh manager reports the same owned resource and does not plan a duplicate create. Assert the legacy `recover()` tests still pass unchanged. Assert malformed/owned-by-another lock cases call no Docker and do not create a terminal job.

  **Verify:** `python -m unittest tests.test_execution_recovery -q` and the new focused tests. Commit as `fix: make job recovery finalization resumable`.

- [ ] **Task 2: Persist a truthful interrupted terminal job and close accounting**

  **Files:**
  - Modify: `skills/report-to-crash-verify/scripts/execution_jobs.py`
  - Modify: `tests/test_execution_recovery.py` and/or `tests/test_execution_jobs.py`

  Add the final settlement sequence after an interrupted attempt and its workspace are proven clean:

  1. Validate/find the durable job identity from immutable plan + signed attempt, or an already-created terminal job record. If the job existed in this process, reuse its record and association-safe data; after restart, reconstruct only fields justified by persisted plan/attempt (never fake finding association, build/test output or exit code). Use the existing private JSON validation and atomic persist path with the job-registry lock.
  2. Persist a terminal `CANCELLED` job with `code='CONTROLLER_INTERRUPTED'`, `ok=False`, clean workspace marker and no normal-phase pass/fail result. Set `executed_real=True` only if the signed attempt proves a container started; otherwise false. `simulated=False`, `backend='docker'` only when those are evidenced by the record. Leave `exit_code` and per-phase result absent when not recoverable.
  3. If the run ledger exists and has an active attempt, close that exact attempt as `ABNORMAL`; if it is already closed, accept only matching prior state. Then close the active ledger as `CANCELED` (never reopen/refund). Close the approval lease as `CANCELED` if active; an already closed matching lease is idempotent. Validate every returned identity against the recovered run/plan/lease before proceeding.
  4. Release the exact recorded project slot only after terminal state/ledger/lease are durable and cleanup evidence is complete.
  5. Clear the journal last. Return a bounded success only when all five facts hold, not merely because `recover()` said `CLEAN`.

  Map each persistence/accounting failure to a stable blocked result with the journal retained. Ensure repeated calls after success perform no Docker or budget mutations. Existing normal terminalization must remain unchanged.

  **Tests:** result has `CANCELLED/CONTROLLER_INTERRUPTED`, `ok=False`, no invented exit code; ledger snapshot closed/canceled with `last_outcomes[phase]=='ABNORMAL'` and attempts not reset; lease canceled; project slot free; journal absent only after all writes; an existing normal `COMPLETED` record is never rewritten to `CANCELLED`. Use fake clock and existing file-backed authority/ledger fixtures.

  **Verify:** focused tests plus `tests.test_execution_jobs` and `tests.test_execution_recovery`. Commit as `fix: finalize interrupted controller jobs`.

- [ ] **Task 3: Inject failure at every settlement boundary and prove resumption**

  **Files:**
  - Modify: `tests/test_execution_recovery.py`
  - Maybe add a small `tests/test_local_controller_recovery.py` if local runtime coverage is clearer.

  Add deterministic fault injection (mock/wrapping only in tests) before each observable commit: after reconcile attempt/container proof, after terminal job persist, after active-attempt closure, after ledger closure, after lease closure, after slot release, and before final journal unlink. For each point, abandon the first manager, construct a fresh manager with the same file-backed authority/ledger and run `recover_and_finalize` again. Assert every case converges to the same terminal state and journal removal with **zero additional create/start calls**. Add a second call after convergence asserting no further Docker/budget writes.

  Also assert the reverse: a failure before cleanup proof cannot report terminal success or clear the journal; an unverifiable ownership identity cannot mutate ledger/lease/slot. Restore/retain any intentional rejection.

  **Verify:** new failure-matrix tests and `tests.test_execution_recovery`, `tests.test_execution_jobs`, `tests.test_execution_budget`, `tests.test_execution_policy`. Commit as `test: cover every recovery settlement boundary`.

- [ ] **Task 4: Wire startup to finalization and verify the server stays closed on pending recovery**

  **Files:**
  - Modify: `tools/controller/local_runtime.py`
  - Modify or add: `tests/test_local_controller.py`
  - Modify: `docs/local-controller.md`

  Change `recover_pending_jobs(jobs, run_dir)` to enumerate bounded valid journals through `execution_journal`, call `jobs.recover_and_finalize(job_id, now=...)`, and return only bounded status/cleanup/result metadata. Do not silently discard an exception or treat `BLOCKED`/`CLEANUP_PENDING` as ready. `local_server.main` must not bind the socket when pending recovery remains, and must print a fixed `RECOVERY_PENDING` or `RECOVERY_BLOCKED` result without paths/raw errors. If no journals exist, startup behavior is unchanged. A successfully finalized job allows startup after reconciliation completes.

  Tests use a fake jobs object with a recover-and-finalize method to verify: every pending id is attempted once, blocked/pending prevents bind, an exception prevents bind, all-success binds only after calls complete, no methods create/submit/run. Keep the existing denied-probe and manual-flag tests.

  Update the controller doc to say startup finalizes interrupted jobs (only after real gate below), and state that a finished interrupted job is not passed/failed test evidence.

  **Verify:** `tests.test_local_controller` plus the full regression run. Commit as `fix: settle interrupted jobs before controller readiness`.

- [ ] **Task 5: Reproduce the real crash during CTest and require complete settlement**

  **Files:** untracked evidence only under `bench/local-controller/`; update `docs/local-controller.md` only with actual observed results.

  Reuse the dedicated `rtc-controller-dev` Colima profile and fixture tooling only if needed; do not weaken its `userns` configuration. Create a new metadata-valid run and explicit grant from the harmless delayed CMake fixture with the **corrected** `ctest --test-dir /work/build` recipe. Start the real foreground controller, invoke real `rtc execute`, and wait until `docker inspect` proves the owned CTest container is running. `kill -9` only that controller process; the client must receive an unknown outcome. Confirm the container was still running on the dedicated daemon at that point. Remove only the verified stale socket after the process is dead, start a new controller with the same config, and let startup finalize before binding.

  Assert after successful restart: no container/workspace/journal remains, terminal job file is durable and readable, status `CANCELLED`, code `CONTROLLER_INTERRUPTED`, `ok=false`, no normal test exit code, ledger closed with no active attempt, lease canceled, project slot released; a second controller start performs no Docker create/start/rm. A subsequent `rtc execute` with the consumed grant may return an authorization denial but must not trigger a container. Capture commands/observations in untracked evidence. If any check fails, stop; do not claim recovery success or weaken the test. Do not attempt another full test with sleep assumptions; wait on observed CTest command.

  **Verify:** record actual command results and Docker before/after observations. Update [local-controller.md](../local-controller.md) removing the previous "restart incomplete" limitation only if all facts pass; otherwise retain and sharpen it.

- [ ] **Task 6: Final verification and handoff**

  Run:

  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts" \
    "${PROJECT_ROOT:?Set PROJECT_ROOT}"/.worktrees/v0.3-docker-validation/.venv/bin/python \
    -m unittest discover -s tests -p 'test_*.py' -q
  git diff --check
  git status --short --branch
  ```

  Expect all tests pass and only one existing NFC/NFD skip. Review diff for hidden fallback execution, weakened assertions, leaked raw paths/logs in protocol output and unintended changes to old evidence. Commit docs/evidence summary only as supported. Leave default Docker context restored and dedicated profile stopped if no longer needed; do not tag, push or merge without a separate request.
