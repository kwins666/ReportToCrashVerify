# Local Controller Execution Implementation Plan

> **For implementer:** Use `executing-plans` task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make the existing `rtc execute` / `rtc cancel` client path usable through an explicitly started local controller process, and prove real build/test, artifact capture, cancellation and restart reconciliation on a harmless CMake fixture. This is developer-side execution-chain evidence, not a production trust boundary.

**Architecture:** Add a foreground Unix-domain-socket daemon that validates the existing v2 newline-JSON protocol and composes the existing `ExecutionJobs`, `ApprovalAuthority`, `DockerExecutor`, recipe and collector libraries. Add a separate development-only operator command for issuing explicit task grants. Socket handlers run work in threads so a second connection can cancel; durable job/authority files make restart reconciliation explicit. The unchanged `rtc execute` / `rtc cancel` clients talk to this daemon. No production account separation, approval UI, automatic daemon, or release claim is introduced.

**Tech stack:** Python 3.14, `unittest`, POSIX AF_UNIX sockets, existing controller modules, real Docker via a dedicated namespaced Colima profile, harmless C++/CMake fixture.

## Constraints

- Work in `${PROJECT_ROOT}/.worktrees/v0.3-local-controller`, branch `feature/v0.3-local-controller`. Do not touch the existing feature worktree or its local `bench/` data.
- Unit/integration tests use fake executors. Only the final explicitly authorized acceptance task may contact the real Docker daemon. Never weaken `DockerExecutor.probe`, auto-approval, isolation checks, retry rules or cleanup checks to make acceptance pass.
- The daemon is manual, foreground, same-user and `--development-only`; its output/docs must not claim authenticated OS accounts, production revocation/admin UI or production security. It may print one startup record and structured logs, but never grants, raw commands from projects, full logs in responses, credentials or unexpected paths.
- The existing installed `rtc execute/cancel` module stays the client. The operator launches the daemon from the trusted checkout with `PYTHONPATH` pointing at that checkout. A persistent system service and installed controller packaging are out of scope.
- Do not automatically start Docker, create grants, execute jobs, tag, push or merge during ordinary CLI/unit tests. No live execution occurs in `rtc plan`, `status` or `validate`.

- [ ] **Task 1: Strict local wire server and threaded request handling**

  **Files:**
  - Create: `tools/controller/local_server.py`
  - Create: `tests/test_local_controller.py`

  Define a library boundary with a `handle_connection`/`handle_request` seam and a `LocalControllerServer` that binds an AF_UNIX socket only. The request parser must mirror the already-tested client contract rather than invent a second dialect:

  - accept only one newline-terminated UTF-8 JSON object no larger than 16 KiB; reject duplicate keys, constants, trailing/missing newline, wrong schema version, unknown operations/fields and invalid plan/finding/run IDs;
  - accept exactly the client's supported forms: `status` with no other fields; `execute` with `{plan_id,intent}` for the legacy service or `{plan_id,finding_id[,run_id]}` for a job; `cancel` with `{plan_id}` or `{plan_id,run_id}`;
  - echo only `request_id` and the operation's supplied identity fields in a closed response. Never echo source text, raw paths, unknown input, grants, backend environment or exception messages.
  - bind only an absolute path outside the configured project workspace, create with mode `0600`, verify after bind that it is a socket owned by the current user and not a symlink, and unlink only the exact socket inode this instance created. Refuse an existing path; never unlink another controller's socket.
  - use one connection per request; dispatch long execute work so another connection can submit `status`/`cancel` concurrently. Synchronize startup/shutdown but do not hold a global lock while waiting for a job. On shutdown stop accepting; do not invent completion for in-flight work.

  **Failing tests first:** malformed/oversized/duplicate/trailing requests produce no backend call; a valid status is accepted by the real `ControllerClient`; two simultaneous connections prove cancel is observed while an execute handler is still blocked; an existing non-socket and a symlink-to-socket are rejected without deletion; owned socket is removed on normal close but a replacement at the same path is not removed.

  **Verify:** run only `tests/test_local_controller.py -v`; expect the new tests to fail before implementation and pass after it. Commit as `feat: add local controller socket server`.

- [ ] **Task 2: Compose durable `ExecutionJobs` behind the server**

  **Files:**
  - Modify: `tools/controller/local_server.py`
  - Modify: `tests/test_local_controller.py`

  Add a narrow adapter around the existing `ExecutionJobs` API; do not copy its approval, budget, probing, isolation, retry or cleanup logic. Use `submit(plan_id, [finding_id], principal=..., now=..., mode='auto', gate_request=...)`, `cancel(job_id, now=...)`, `job_id_for(plan_id)` and `reconcile(job_id)` as appropriate. `mode='auto'` does not authorize; the exact development grant must already exist. Resolve task identity from the configured trusted run directory and plan; requests never choose commands, limits, env, image or root.

  The response mapper must use an explicit allowlist compatible with `ControllerClient`: enough identity/progress terms for the caller to distinguish completed, denied/blocked, cancelled, unknown and `CLEANUP_PENDING`; never copy the whole job record. Preserve the distinction between `executed`, `executed_real`, `simulated`, container/test exit state and cleanup. A persistence, authority or executor exception maps to a stable uppercase code and never claims success or triggers a duplicate attempt.

  Runtime composition must accept closed, validated configuration from a trusted controller-owned file outside the project workspace: run/workspace paths, socket and state paths, principal, expiry and resource bounds, approved catalog/recipe and real image catalog. Use `ApprovalAuthority` with `FileApprovalBackend`; use the existing real `DockerExecutor` default only in the explicit real launch path. Test-only fake executors are injected via constructor parameters and never selectable from a socket request or config supplied by the project.

  **Tests:** gateway maps a denied missing grant to `NEED_AUTHORIZATION` without calling an executor; a synchronous fake job exposes `executed=False` and `executed_real=False`; a completed fake result preserves raw nonzero test failure; a cancel request calls only the matching job; malformed/unknown job ids produce a fixed error; mapping strips unknown/private fields from a deliberately noisy fake record. Any facade retry/cancel call must be tested to occur at most once.

  **Verify:** run the new test module plus the existing `test_execution_jobs.py` and `test_execution_recovery.py`; all pass. Commit as `feat: bridge local controller to execution jobs`.

- [ ] **Task 3: Manual daemon and explicit development approval entry points**

  **Files:**
  - Create: `tools/controller/local_operator.py`
  - Modify: `tools/controller/local_server.py` (standalone `main` only)
  - Create: `tests/test_local_operator.py` (or extend `test_local_controller.py` if helper coverage stays small)
  - Modify: `docs/usage.md`, `README.md`

  Provide two separate executable Python modules, both run from the trusted checkout with the project runtime Python:

  - `python -m tools.controller.local_server serve --config PATH --development-only` runs one foreground daemon. Missing `--development-only` exits nonzero without binding. It logs one sanitized readiness line only after startup validation/probe succeeds, handles signals by closing the listener, and says reconciliation is required rather than claiming an interrupted job finished. Startup must not issue grants or start jobs.
  - `python -m tools.controller.local_operator grant --config PATH --plan PATH ...` is a separate invocation which reads the immutable plan and trusted config, confirms the plan is stored for the configured run, then explicitly calls `ApprovalAuthority.issue_grant` with action/scope/expiry arguments bounded by the trusted config. It never imports a socket request, never is callable by the daemon's execute operation, and never prints the signed grant. It is a development stand-in for a human approval service, not production authentication.

  Keep config fields closed and document them in [docs/local-controller.md](../local-controller.md): development-only marker, run/workspace roots, state/approval directories (outside workspace), socket path, principal label, allowed actions, time/resource ceilings, catalog/recipes and image catalog. Validate paths and modes before binding. Invalid/missing config/probe returns a fixed diagnosis; do not leak raw YAML/JSON or printed host paths in protocol responses.

  **Tests:** subprocess without `--development-only` binds nothing and does not call authority/executor; startup with a fake/denied probe creates no job; an explicit grant command persists to the configured file store and a fresh in-process authority can read it; a request cannot create/extend a grant; ordinary `rtc plan/status/validate` never import or start the daemon.

  **Verify:** targeted module tests and `tests/test_execution_policy.py`; all pass. Do not use real Docker. Commit as `feat: add manual local controller entry points`.

- [ ] **Task 4: Real socket lifecycle tests with fake executors**

  **Files:**
  - Expand: `tests/test_local_controller.py`
  - Add docs text only if observed limitations need recording: `docs/local-controller.md`

  Drive the actual daemon thread, real AF_UNIX socket and real `ControllerClient` with an injected in-process fake executor for deterministic lifecycle coverage:

  1. an authorized fake build/test completes; the response has echoed identities, test exit preserved, cleanup clean and `executed_real=False`; no real process/Docker was used;
  2. a second connection cancels a deliberately blocked fake job while the first execute request is waiting; only after fake removal is confirmed does cleanup report `CLEAN`, and no retry/launch follows;
  3. kill/close and reconstruct the manager against the same file authority/run state; recovered terminal or interrupted fake jobs are reconciled/retained according to existing rules and no duplicate submission is observed;
  4. a lost response/controller socket close after acceptance leaves the calling client in a conservative state; no automatic retry occurs and a new connection can inspect only allowed state;
  5. no TCP socket is used (guard `socket.socket` so only `AF_UNIX` is allowed in this module's tests).

  **Verify:** new module plus `test_controller_client` coverage in `test_docker_contract.py` and `test_execution_recovery.py`. Full suite later. Commit as `test: cover local controller socket lifecycle`.

- [ ] **Task 5: Real namespaced Docker profile and harmless fixture**

  **No product-code change initially.** Use a new, separately named Colima profile, for example `rtc-controller-dev`; do not modify the existing default Colima instance. Configure the profile's `docker.userns-remap: default` locally (Colima maps its `docker` section to `daemon.json`), start it, and verify the actual daemon reports cgroup v2, seccomp, a runc runtime and a user-namespace-related security option accepted by the existing adapter. Record the exact profile config and commands in the local acceptance notes; if user-namespace isolation cannot be verified, stop before controller execution. Do not disable the adapter probe.

  Build one dedicated, disposable fixture image using a reviewed recipe from a pinned Debian base and install only the minimal C++/CMake/Ninja packages needed by the existing built-in `ctest-approved-v1` recipe. This is the only task allowed to fetch fixture packages; target containers remain network-disabled. Never use the production/default Docker context for the acceptance job.

  Use the repository's synthetic CMake fixture (`tests/pilot/project`, project `rtc_synthetic_example`, test `synthetic_example_test`) as the passing source. For cancellation, copy it under an untracked bench directory and add only a bounded sleep in its test executable so kill/cancel has time to act; that copy is test data, not project code. Generate a real source snapshot, test catalog and immutable plan via existing `rtc plan` input rules. Put credentials, state, socket and built image IDs under a separate untracked `bench/local-controller/` lab directory, never in tracked tests/docs.

  **Stop conditions:** any need to weaken `DockerExecutor.probe` or mount/UID/network limits; missing cmake/ninja/gcc or a failed build caused by fixture image setup must be fixed in the image, not by changing the recipe or running host builds.

- [ ] **Task 6: Execute the real controlled acceptance and record honest evidence**

  **Files:** runtime evidence under `bench/local-controller/acceptance/` only; tracked summary may be `docs/acceptance-local-controller.md` after success, with doc links in README.

  With the dedicated context, explicit foreground daemon and separate operator grant, use the real `rtc execute` client to complete a benign build and `synthetic_example_test` through the socket. Confirm from persisted controller/job records and real Docker observations, not from the response alone:

  - actual container create/start/finish happened on the intended namespaced daemon, snapshot was read-only, rootfs read-only, network none, no Docker socket, bounded CPU/memory/time/PIDs/tmpfs and no added capabilities;
  - build and CTest ran the real synthesized programs; successful test exit status is separate from target-vulnerability verdict;
  - job record has nonempty output/artifacts and the captured exit code; collector output is bounded and unmodified;
  - rerunning the same completed plan reuses the terminal job without starting a duplicate container;
  - a second real long-running fixture job is cancelled through `rtc cancel`, and records prove container removal before `CLEAN` (if cancellation loses the race, use a longer deterministic fixture timeout and repeat only per the app's rules, never convert failure to pass);
  - terminate/restart a controller while a long-running job is active, then run `reconcile`/restart recovery: either the exact owned container is reclaimed/removed once, or the honest outcome is retained blocked and the limitation recorded. No new duplicate execution is allowed.

  If any real gate fails, stop; record a limitation or blocked acceptance, do not mark success and do not change thresholds. A successful record must state: one developer-side local execution chain; same-user/development approval; not production controller endpoint/auth/approval separation/installer/release evidence; one fixture and one host only; no Finding verdict auto-created from job success.

  **Verify:** real command outputs captured under the lab directory, `rtc validate` for any unrelated case untouched, and summary verified against hashes. Commit documentation only if the real evidence supports every claim (`docs: record local controller acceptance`). Otherwise commit only the failing limitation report after review, never a success claim.

- [ ] **Task 7: Regression, documentation, and integration gate**

  **Files:** `README.md`, `docs/usage.md`, `docs/execution-trust.md`, `docs/local-controller.md`, any touched module docs/tests.

  Document the actual operator workflow and boundaries: prepare plan/grant, start `local_server serve --development-only`, configure `--endpoint` for `rtc execute/cancel`, stop daemon, inspect recorded outputs; distinguish real vs fake and pending vs clean. Update the old statements that there is no local endpoint/server only to the exact extent implemented, while preserving all production NOT_RUN claims. Do not add a production installer service, auto-start, tag or release claim.

  Run:

  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/skills/report-to-crash-verify/scripts" \
    .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -q
  git diff --check
  ```

  Expect exit 0 and one existing NFC/NFD skip. Review the complete diff for leaks (grants, socket path, host-specific absolute paths, full logs) and for accidental weakening of existing tests. Commit the final docs/tests. Stop before any tag, push, merge or worktree cleanup; those follow a separate explicit decision.
