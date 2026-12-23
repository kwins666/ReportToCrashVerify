# Execution approval trust boundary (v0.3 Task 2)

> **2026-12-21 follow-up:** a manual, same-user
> [development controller](local-controller.md) now speaks the local Unix
> socket protocol and can run a namespaced-Docker fixture with an explicit
> development grant. It is not an authenticated deployed controller; the
> production account, approval UI, revocation and installation gaps below
> remain open. See the follow-up for real fixture results and limits.

Status: **offline checkpoint implemented and tested with synthetic records,
an in-process fake controller, an injected fake Docker runner and a local
fake Unix-socket peer; no real controller server, approval service, user
confirmation channel, revocation service or Docker execution is deployed or
verified.** This document describes the intended boundary and the deployment
prerequisites; it is not a claim that those prerequisites already exist.

## Enforced decision boundary

| Level | Actions | Rule |
|---|---|---|
| L0 | `read_materials`, `validate_materials`, `archive_materials`, `report` | Read-only specified materials are allowed in `auto` and `interactive` modes without a grant, container or network. No execution job is started. |
| L1 | `build`, `test`, `collect_metrics` | Requires an explicit per-task grant bound to the exact plan in **both** modes, plus `policy.execution_gate(...) == ALLOW`. `auto` never implies approval. In `interactive`, the legacy gate additionally needs the host's explicit confirmation (`authorized=True`); the mapping's own `mode` cannot downgrade the caller's mode. |
| L2 | `pull_image`, `fetch_dependencies`, `build_image`, `increase_budget` | Requires a separate L2 grant for its approved network sources, dependency IDs, image digest and budget, **and** a valid L1 approval for the same (new) plan digest. Widening any scope field or changing the plan digest denies until new approval is issued. L2 still has to pass the legacy gate. |
| L3 | `privileged_container`, `host_direct`, `host_mount`, `sensitive_mount`, `disable_isolation` | Permanently `BLOCKED` in both modes, even with interactive confirmation or a valid-looking record. `issue_grant` refuses to create L3 records. The new layer also blocks the legacy gate's authorized `host` environment, while `policy.execution_gate` itself is unchanged. |

The legacy `policy.execution_gate` remains one layer: its own tests still
observe `ALLOW` for permitted auto-isolated and explicitly authorized host
requests. The new layer can only add requirements, never relax it. Missing or
invalid task approval yields `NEED_AUTHORIZATION` (or `BLOCKED` for tampered
records, L3 or broken storage) and the fake controller starts no job.

A grant binds all of: `grant_id`, `issuer`, `principal` (user), `project_id`,
`run_id`, canonical `plan_digest` (the SHA-256 plan ID from Task 1), `level`,
sorted allowed `actions`, `scope`, `policy_version`, `issued_at`,
`expires_at`, `revoked` and a canonical `record_digest`. `scope` contains
`image_digest`, allowed `network` sources, allowed `dependencies` and the
five-field resource/retry `budget`. L1 grants must be offline with no new
dependencies; L2 grants may widen only the separately approved fields. A
requested scope must be a subset of the approved bounds (same image digest,
no new sources/dependencies, no larger budget).

The controller consumes a matching grant at most once, atomically creating an
`ACTIVE` lease bound to the same fields. Replaying the grant is denied.
Retries use the same `lease_id` (and in interactive mode still require fresh
host confirmation through the gate). `finish_lease`/`cancel_lease`, grant
revocation, expiry, plan-digest change, requested-scope widening or a terminal
lease make retries fail. L2 authorization leaves the fresh L1 grant available
for the actual build/test task and rechecks either a valid unconsumed L1 grant
or an active L1 lease on the same plan.

## Components and current implementation

- `skills/report-to-crash-verify/scripts/execution_policy.py` is the pure
  decision layer: `check`, `authorize`, record builders/validators, explicit
  `now` clock, no I/O, no environment, no wall clock and no process start.
- `tools/controller/approval.py` is controller-side code: `ApprovalAuthority`,
  `FileApprovalBackend` (default when `store_dir` is given) and
  `InMemoryApprovalBackend` (explicit test/offline-simulation backend only).
  It is not imported by `rtc.py`.
- `rtc plan` still records only a proposal (`executed: false`,
  `approval: {status: NOT_REQUESTED, required: true}`). This task adds no CLI
  approval, grant, execute or `--yes` command. Tests assert those invocations
  return `BAD_ARGUMENTS` and do not create approval state.
- Tests use real canonical plans and grant records, temporary directories, a
  fake clock and an in-process `FakeController`; they start no Docker, network
  or external process.

### Why pure functions are not the authority

`execution_policy.authorize`/`check` evaluate records supplied by their
caller; they do not authenticate provenance and start nothing. Only the
controller-side `ApprovalAuthority` loads grants from its signed private store.
Passing workspace JSON, a self-signed dictionary with a recomputed
`record_digest`, environment variables, `--yes` or an Agent boolean to the
authority has no effect. `ApprovalAuthority.authorize` has no grant/record
parameter; trusted code must never expose `issue_grant` or the store to the
Agent/model process.

### File backend integrity and atomicity

`ApprovalAuthority(store_dir, workspace_root=...)` refuses a store equal to,
inside, or an ancestor of the given project workspace, before creating any
store directory or key. The guard combines a conservative case-folded
lexical containment check with filesystem identity: `st_dev`/`st_ino` from
`os.stat` of the existing path and each existing ancestor, plus
`os.path.samefile` on the resolved paths. On default case-insensitive APFS,
for example, `Workspace/approvals`, `workspace/approvals` and
`WORKSPACE/nested/approvals` all reach the same existing workspace directory
identity even though `Path.resolve(strict=False)` preserves the caller's
casing for the missing leaf. A store directory that is a parent of the
workspace is refused by the same identity check, and symlink aliases are
caught through resolved paths and identity. Any path that cannot be inspected
fails closed with `UNSAFE_STORE_LOCATION`.

`FileApprovalBackend` requires a private directory (`0700`, owned by the
current controller account) and creates `authority.key` (32 random bytes,
`0600`), `state.json` and `approval.lock` (both `0600`). `state.json` contains
grants, leases and consumed-grant markers and is authenticated by HMAC-SHA256
under the controller key; every record also carries its canonical
`record_digest`. Any modified field, injected record, reactivated lease,
malformed JSON, unsafe file type or insecure state file permission fails
closed. Updates use a same-directory temporary file created with
`O_CREAT|O_EXCL|O_NOFOLLOW`, `fchmod`, `fsync`, `os.replace` and directory
`fsync`, all anchored to the store directory descriptor.

The directory and key are revalidated on every transaction, not only at
construction. The backend opens the store directory with
`O_DIRECTORY|O_NOFOLLOW` and checks that its `st_dev`/`st_ino` still match
the pinned identity, that the owner is still the controller account and that
its mode is still private. The key is opened relative to that directory
descriptor with `O_NOFOLLOW`; `fstat` and a bounded read check that it is
still the pinned inode, regular file, controller-owned, private and
byte-for-byte the originally loaded key. The lock and state files are also
opened relative to the directory descriptor with `O_NOFOLLOW` and checked
via `fstat` for type, owner and private mode; the lock inode is pinned after
first use. If the directory becomes group/world-accessible, is replaced by a
symlink or a different directory inode, or if the key file changes
permissions, inode, contents, becomes a symlink or disappears, subsequent
transactions raise `APPROVAL_STORE_TAMPERED` and `authorize` returns
`BLOCKED` without starting a job. Restoring the exact original private
directory/key/lock identities restores service; otherwise service remains
blocked. These checks narrow race windows and detect post-startup weakening
but are still not a substitute for OS-level account separation.

Every transaction holds an exclusive `fcntl.flock` on `approval.lock` (and an
in-process lock for threads), verifies the store signature, validates the
request through the pure layer, and commits the consumed marker plus new
lease in one write. A concurrency test with eight threads observes exactly
one `ALLOW` and seven `GRANT_ALREADY_CONSUMED` denials with one recorded job
and one persisted lease.

### Rollback and key compromise: accepted limitations

The HMAC and per-record digests provide authenticity and integrity under the
controller key, not freshness or monotonicity. The file backend has **no
external monotonic anchor** (no remote counter, append-only ledger, HSM
counter or trusted timestamp). Restoring an older validly signed
`state.json` snapshot — from a backup, VM/filesystem snapshot, operator
restore or controller-account compromise — passes HMAC verification exactly
like current state. A snapshot taken before a grant was consumed, before a
revocation, or before `finish_lease`/`cancel_lease` can be restored to make
the consumed grant usable again, undo the revocation, or make the closed
lease `ACTIVE` again.

**Restore/rollback resistance is explicitly out of scope for this v0.3 Task
2 offline checkpoint, alongside compromise of the controller account or its
`authority.key`.** Single-use, revocation and lease-closure guarantees are
conditional on the store's current signed state being the latest state.
`test_signed_file_state_rollback_is_a_documented_limitation` demonstrates
this behavior and pins the honest limitation; the backend does not detect a
rollback. Production deployment must not claim rollback-resistant approvals
until an external monotonic anchor that cannot be rolled back with the file
is deployed and independently tested, and restore procedures must treat
snapshots as stale/deny-by-default.

## Deployment prerequisites (not yet deployed)

Real production enforcement cannot be claimed from these offline tests. A
separate deployment must provide all of the following and pass its own
acceptance with real OS accounts/permissions and a real user channel.

### Accounts and permissions

| Principal | Responsibility | Required separation |
|---|---|---|
| Human user | Reviews the displayed approval summary and explicitly confirms/denies through the trusted confirmation channel. | Distinct human identity authenticated by the host/confirmation UI; never an Agent or model session. |
| Trusted confirmation service / controller admin | Calls `ApprovalAuthority.issue_grant` only after recording the human decision; calls `revoke_grant` on revocation. | Runs under the controller/admin account or a narrowly privileged helper, not the project-user account. |
| Controller service account (for example dedicated `rtc-controller`) | Runs the controller endpoint/service from a root-owned, read-only deployment; owns `authority.key` and approval state; later holds Docker access. | Dedicated OS account, not the Agent/project user. Store `/var/lib/rtc-controller/approvals` (or equivalent) mode `0700`, files `0600`, owner controller; parent root-owned. Agent, build user and target containers cannot read/write the store, key, process memory, controller socket or Docker credentials. |
| Host orchestrator (`rtc` caller) | Submits immutable plan IDs/task requests and receives decisions/status. | Runs in a process that can reach the controller endpoint but cannot approve itself; its authenticated identity is distinct from the human approver. |
| Agent/model and project workspace | Proposes actions/plans and reads/writes ordinary project/run files. | No controller credentials, no store access, no grant issuance API, no Docker socket. If the host cannot prove the Agent cannot bypass the controller and reach the store/backend directly, only the simulated/offline mode may be used. |

The file backend's key is currently a `0600` file beside the store. It detects
workspace/user tampering and torn or forged records while permissions hold,
but it does not protect against compromise of the controller account itself:
such compromise exposes the key and store, allowing forged state or restoring
an older validly signed snapshot (the rollback limitation above). A deployed
service should place key custody in OS keystore/HSM or an equivalently
isolated secret store and pair it with an external monotonic anchor. The
permission checks, per-transaction revalidation and location guard are
necessary but not a substitute for OS-level account separation that this
offline environment cannot create or verify.

### Controller endpoint and calling identity

A real service (Task 5 supplies only an in-process library and a local Unix
client helper; **no server process or listening endpoint is present here**)
must bind a local Unix-domain socket or authenticated loopback/mTLS endpoint reachable only by
the orchestrator account, outside the project workspace. It must derive the
caller `principal` from authenticated peer credentials/session identity and
never from Agent-supplied JSON, environment variables or booleans. In this
task `ApprovalAuthority.authorize(plan, action, principal, now, ...)` receives
`principal`, `now`, `mode` and the legacy gate capabilities from its trusted
caller; tests simulate that caller. The service must also enforce request
size/rate limits, log denials/approvals without storing tokens, and never
accept a grant record from the workspace.

### User confirmation channel

The trusted host UI or a separate human-admin channel must display the real
project path, input/source snapshot, approved test IDs, image digest, network
sources, dependency IDs, CPU/memory/time/retry budget, read/write boundaries
and expiry before asking the human to approve. Only the trusted confirmation
service, acting after that explicit decision, may call `issue_grant` with the
exact canonical plan digest and scope. There is no real UI/channel in this
task; tests call `issue_grant` directly as a stand-in. If the channel is
unavailable the controller must return `NEED_AUTHORIZATION` and must not
self-approve. Interactive step confirmation is likewise supplied by the
trusted host through the legacy gate request; an Agent boolean is not a
confirmation.

### Revocation and lifecycle operations

The trusted administrator/controller service exposes `revoke_grant(grant_id)`
(not reachable from project workspace or Agent CLI). Revocation sets
`revoked=true` in the signed record, marks every `ACTIVE` lease for that grant
`REVOKED`, and makes new starts and retries fail with `GRANT_REVOKED`. Task
completion/cancellation uses `finish_lease`/`cancel_lease`; expiry is checked
against the trusted clock; changed plan digest or widened scope invalidates
the lease/grant. An emergency stop may disable the controller service; store
deletion/key loss invalidates all records but must follow audit procedures.
Revocation and lease closure are recorded only in the current signed state:
restoring an older signed snapshot undoes them (see "Rollback and key
compromise" above). There is no external revocation tar pit or monotonic
anchor in this checkpoint. Invalid grant/lease identifiers and malformed
admin inputs raise `ApprovalError` with a stable code; trusted-admin APIs do
not leak raw `TypeError` or policy-internal exceptions.
No real operator UI or external revocation channel is deployed in this task;
revocation is tested by direct trusted calls to the authority.

## Known limitations

- No deployed controller endpoint/process, separate controller OS account,
  user confirmation UI, operator revocation channel, audit log, key
  rotation/HSM custody or validated Docker integration exists yet. Task 5
  adds only the in-process service library, the Docker adapter shape driven by
  an injected runner, an explicitly synthetic simulation backend and a local
  Unix-socket client helper. Real Docker and a real rootless daemon are
  **NOT_RUN**; fake-runner contract tests do not establish kernel/container
  isolation. See "Task 5 offline checkpoint" below.
- `InMemoryApprovalBackend` is non-persistent, single-process and for
  tests/simulation only. `FileApprovalBackend` is single-host POSIX
  (`fcntl.flock`), not a network/distributed lock and not validated on
  network filesystems.
- Pure `authorize`/`check` are evaluators of already-trusted records, not
  authentication. Production code must go through `ApprovalAuthority`.
- The file backend's HMAC key in a `0600` file assumes the controller account
  is uncompromised; the tests run as one user and cannot prove OS account
  isolation. Workspace JSON/env/CLI tests prove the authority ignores those
  inputs, not that a hostile same-user Agent is isolated at the OS level.
- **No rollback resistance:** `FileApprovalBackend` has no external monotonic
  anchor. Restoring an older validly signed `state.json` snapshot is not
  detected and revives consumed grants, undoes revocations and reopens closed
  leases; this is accepted alongside key compromise and explicitly out of
  scope until a production monotonic anchor exists. The rollback test is a
  characterization test of this limitation, not a security guarantee.
- Scope fields (network sources, dependencies, image digest, resource/retry
  budgets) are validated/bound as data only. No image pulling, dependency
  fetching, container build, budget accounting/ledger or job execution is
  implemented by this task; cumulative budget accounting, images, executor
  and controller service are later tasks. Passing these tests does not
  establish real isolation or vulnerability status.
- The legacy gate still permits authorized host execution by itself; callers
  must use the combined new authorization layer. Removing or rewriting that
  gate is explicitly out of scope. Only an explicitly issued L1/L2 grant plus
  legacy `ALLOW` may start an execution job; all other decisions are
  non-executable.


## Task 5 offline checkpoint: executor, Docker adapter and service library

Status: **offline library and contract tests only; real Docker NOT_RUN and no
controller daemon, endpoint server or `rtc execute/cancel` wiring exists.**
The offline `rtc` CLI does not import `tools.controller.*` or
`controller_client`. No approval, image, grant, budget or execution state is
created merely by importing or constructing these modules.

Implemented components:

- `tools/controller/executor.py`: abstract `Executor` with exactly
  `probe / prepare / run / cancel / reconcile`; frozen `ExecutionPlan`
  revalidated from Task-1 data; opaque immutable `PreparedJob`; finite
  `ExecutorError` codes and `SyntheticExecutor`. The synthetic backend is
  marked on every result with `synthetic: true`, `simulated: true`,
  `enforcement: "NONE_SYNTHETIC"`, `executed_real: false`; it performs no
  isolation or execution and is never evidence of a real test run.
- `tools/controller/docker_backend.py`: `DockerExecutor` (alias
  `DockerBackend`), `CommandRunner` shape `run(argv, timeout=...)`,
  `CommandResult`, `RunnerTimeout`, and `SubprocessRunner` using
  `subprocess.run(argv, shell=False)` with an explicit quiet environment by
  default. `probe` requires a reachable Linux daemon of at least version
  24.0, cgroup v2, runc, builtin/default seccomp, positive observed
  `NCPU`/`MemTotal`, and a rootless or effective user-namespace marker; any
  missing/contradictory datum returns `BLOCKED` with a fixed code. `prepare`
  re-verifies the read-only snapshot artifact against the plan's
  `source_sha256`, inspects only the exact approved local image digest and
  platform (never pulls/builds/loads), and builds an argv tuple from the
  immutable plan, verified snapshot path, fixed controller-owned command and
  resolved finite limits. `run` creates a labelled container, re-checks the
  daemon's actual inspect configuration **before start** (read-only root,
  non-root 65532:65532 user, drop ALL/no added caps, no-new-privileges,
  seccomp not unconfined, network none, private pid/uts/userns/cgroup/IPC,
  no privileged/devices/device requests, runtime runc, read-only snapshot
  bind mount only, no Docker socket or extra host bind, bounded `/tmp` and
  `/work` tmpfs, pids/memory/swap/CPU limits), blocks and removes the
  unstarted owned container on any missing capability, then starts, waits
  under a finite timeout, maps exit/timeout/cancel/wait failures to fixed
  codes, kills/removes on timeout or cancellation and removes only the
  verified owned id. Cleanup re-inspects labels before every removal. Any
  ownership mismatch never issues `rm`; cleanup failure records
  `CLEANUP_PENDING` with only the owned id retained for `reconcile`.
  Duplicate cancellation is idempotent and unknown/invalid job ids issue no
  Docker commands. No `pull`, `run`, `build`, `ps`, `system prune`,
  `volume prune`, `network prune` or global cleanup command exists. Results
  never include raw runner exceptions, stderr or paths. A fake runner marks
  results `simulated: true`, `executed_real: false`.
  Cancellation during an in-flight `create` or `start` never claims `CLEAN`:
  `cancel` records the request and returns `CLEANUP_PENDING`
  (`CANCEL_IN_PROGRESS`). `run` re-checks the cancellation flag under the job
  lock before publishing `STARTING`, and once an ambiguous `create`/`start`
  returns it kills/removes only a verified owned container or reports
  `CLEANUP_PENDING`. An ambiguous create timeout whose daemon inspect is
  missing/errors after the timeout is `CLEANUP_PENDING` /
  `OWNERSHIP_UNVERIFIED` (never clean or retryable); reconcile may adopt and
  remove only a uniquely named container whose id, name and labels all match.
  A timed-out/errored start is cleaned up if possible but reported with
  `START_UNVERIFIED` and is never retryable. Results claim
  `DOCKER_DAEMON_AND_CONTAINER_CONFIG` only after the job's effective
  container configuration was verified; probe and pre-run denials report
  `NOT_VERIFIED`.
- `tools/controller/service.py`: `ControllerService` is the library the
  future trusted controller process would call. Its request payload is closed
  to `{"plan_id", "intent"}`; principal, trusted time, mode, legacy gate
  request and retry lease id are separate trusted-caller arguments. It
  resolves the persisted Task-1 plan and recomputes its digest, calls
  `ApprovalAuthority.authorize` (single-use grant -> lease or same-lease
  retry) and enforces the existing `policy.execution_gate` layer, verifies
  the read-only snapshot artifact and that every plan test id maps through a
  trusted approved-test catalog to a regular file in that snapshot, probes
  the executor, resolves finite Task-3 limits (clamping to daemon-observed
  CPU/memory for Docker and requiring every process/temp-disk/log/artifact/
  step cap), opens the cumulative `BudgetLedger`, prepares, reserves an
  attempt, runs under the minimum remaining/step/lease timeout, finishes the
  attempt with the mapped outcome, and closes or keeps active the ledger and
  lease. Only recoverable infrastructure failures (`CREATE_FAILED`,
  `START_FAILED`, `WAIT_FAILED`) with clean cleanup leave the same lease and
  ledger active for retry; timeouts, cancellations, non-zero test exits,
  policy/isolation blocks and cleanup-pending outcomes are terminal.
  Pre-run failures cancel the lease (and idle ledger if opened); a consumed
  grant is not silently reconnectable. Host/custom executor backends are
  rejected with `UNTRUSTED_EXECUTOR`; only the exact Docker adapter or the
  explicit synthetic simulation is accepted. Errors are mapped to fixed
  codes; raw authority/runner/parser diagnostics are never echoed. `ok`
  describes the represented lifecycle only and is not proof of real
  execution: `executed`/`executed_real` stay false for synthetic and
  fake-runner contract runs.
  `retryable` is true only while the ledger still has an unused retry for the
  attempt kind and `can_start` permits another attempt; exhausted retries or
  cancelled/uncertain outcomes close the ledger and task lease terminally.
  A duplicate overlapping retry that reaches `ATTEMPT_IN_PROGRESS` does not
  cancel the active attempt's lease or ledger. A failure/zero result from the
  remaining-budget lookup after reservation aborts before `run` (never a
  guessed one-second timeout), finalizes the reserved attempt as `ABNORMAL`
  and closes the ledger and lease. Pre-probe denials report
  `enforcement: "NOT_VERIFIED"`. `SyntheticExecutor.reconcile` keeps
  non-empty remaining ids as `CLEANUP_PENDING`, never `CLEAN`.
- `skills/report-to-crash-verify/scripts/controller_client.py`:
  `ControllerClient` and standalone `main` speak bounded newline-delimited
  strict JSON only over an absolute local POSIX Unix-domain socket outside an
  explicitly supplied workspace. URL schemes/relative/traversal/symlink or
  non-socket endpoints fail closed. With no endpoint, or when the socket is
  absent/unreachable/times out, every operation returns a structured
  `status: "UNAVAILABLE"`, `executed: false`, `code:
  "CONTROLLER_UNAVAILABLE"` (or fixed endpoint/protocol code) with no fallback
  execution. Requests carry only operation and plan id/intent; malformed,
  duplicate-key, unknown-field, wrong-type or oversized responses are
  rejected without echo. Not wired into `rtc`; no CLI execute/cancel exists.
  Workspace exclusion uses case-folded component overlap plus filesystem
  identity checks of existing paths/ancestors in both directions (like the
  approval store guard), so case-variant, symlink and ancestor endpoints on
  case-insensitive filesystems fail closed.

Task 5 limitations and deployment work explicitly NOT done:

- **Real Docker is NOT_RUN.** Only argv shapes and simulated `docker` JSON
  responses through an in-process fake runner are tested. Rootless daemon
  flags, actual kernel namespace/cgroup/seccomp/mount enforcement, Docker CLI
  version compatibility (`--pull=never`, tmpfs options, inspect fields),
  container exit behavior and real cleanup are unverified. The adapter
  intentionally fails closed if daemon data differs from its assumptions.
- The Docker container command is a controller-owned fixed argv placeholder
  (`/bin/true` default); there is no recipe/build/test directory execution
  yet (Tasks 6+). Logs and artifacts are not collected; `--log-driver=none`
  avoids unbounded host logs in this lifecycle-only adapter.
- Ownership records, executed job tombstones and cleanup-pending resources are
  in memory only. A fresh process cannot reconcile an old job and returns
  `UNKNOWN_JOB` without touching Docker; durable ownership/restart
  reconciliation is Task 8.
- No controller Unix-socket server, authenticated peer-principal derivation,
  request rate/size limiter at a server, multi-run scheduling, operator UI,
  OS account separation, or Docker daemon access isolation is deployed. The
  client validates the socket path before connecting but does not itself
  authenticate the server or eliminate same-user filesystem races.
- `SubprocessRunner` is untested against a real Docker binary; production
  must provide its explicit controller-local environment/approved rootless
  Unix endpoint. The default quiet environment does not inherit real HOME or
  Agent credentials.
- The service trusts its injected `ApprovalAuthority`, clock and executor
  composition; tests use the real in-memory/file authority with fake clock
  and fake runner or explicit synthetic backend. Passing Task 5 offline tests
  proves only the fail-closed control flow and command contract, not real
  isolation, vulnerability status or production readiness.

## Task 6 offline checkpoint: recipe-aware isolated phases, shared jobs and CLI endpoint wiring

Status: **offline library/CLI contract implementation and tests only; real
Docker, a real rootless daemon, real CMake/Configure/Build, real CTest and a
deployed controller server are NOT_RUN.** The product `rtc execute` and
`rtc cancel` commands now speak only to a configured local controller socket
through `ControllerClient`; there is still no listening controller daemon in
this repository, so a real end-to-end CLI-driven container execution is not
claimed. Passing tests use an in-process Docker CLI simulator and an injected
fake runner; no real Docker binary, image pull, host build or network is used.

Implemented components:

- `tools/controller/recipes.py` remains the fixed trusted recipe registry.
  `Recipe.commands_digest()` returns a canonical SHA-256 over recipe adapter,
  version, configure/build argv steps and every approved test's CTest argv.
  Raw project commands and caller strings are never interpolated into argv.
- `tools/controller/workspace.py` provides `BuildWorkspace`, the
  controller-owned workspace shared by the separate per-step containers of
  one job. It is created below the private `0700`
  `<run>/execution/jobs/workspaces` directory, has a `0600` ownership marker
  and `0600` `flock` lock file outside the mounted tree, and is removed only
  after re-verifying marker, owner and directory inode/dev identity using
  dirfd-relative `O_NOFOLLOW|O_DIRECTORY` traversal: every descended
  directory must be a real directory owned by the controller with unchanged
  identity, symlinks are unlinked without dereference, and any mismatch
  refuses cleanup with `CLEANUP_PENDING` while keeping the handle/lock for
  retry. The leaf mounted at `/work` is writable by the container's mapped
  non-root uid while the private parent keeps other host accounts out.
  Arbitrary caller host directories are rejected (no marker or wrong
  plan/run/owner token). Because a real container mapping may create host
  descendants owned by a mapped subuid, such trees are refused rather than
  risked; real rootless UID mapping remains unverified.
- `tools/controller/docker_backend.py` adds the recipe-aware
  `DockerExecutor.prepare_recipe(plan, snapshot_dir=..., limits=..., recipe=...,
  phase='build'|'test', workspace_dir=...)` and `run(prepared, ...)` handling
  of multi-step prepared phases. Each configure, build or CTest argv step is
  executed in its own isolated container: the create argv retains read-only
  root, non-root `65532:65532`, drop ALL capabilities, no-new-privileges,
  builtin seccomp, network none, private namespaces, pids/memory/swap/CPU
  limits, bounded noexec `/tmp`, and the exact local image digest — never a
  pull. `/src` is the verified read-only snapshot; `/work` is the single
  shared rw controller workspace bind mount instead of a fresh tmpfs. The
  daemon inspect document is re-verified before start, including the exact
  workspace mount source and `RW=true`; a `tmpfs /work` or extra bind blocks.
  Results record `phase` and `commands` (each argv plus status, code,
  exit_code, started, cleanup and ok). A failed/blocked/timed-out/cancelled
  step stops the phase and later steps are `NOT_RUN`. Task 5's single-command
  `prepare`/`run` path with its default `/bin/true` placeholder is retained
  only for backward compatibility of existing Task 5 service tests; the
  Task 6 jobs path never uses it.
  Execution is bound to the exact immutable `PreparedJob` object registered
  by this executor; a caller-forged job reusing a registered id or supplying
  its own step argv is rejected with `INVALID_PREPARED_JOB` before any
  Docker command. Cancellation intent is phase-level state preserved across
  step transitions: cancellation between steps stops further creates/starts
  and returns a `CANCELED` summary with per-step `COMPLETED`/`NOT_RUN`,
  exit_code, cleanup, commands and verified enforcement history (no
  `INVALID_PREPARED_JOB` exception). A successful recipe phase reports
  top-level `exit_code: 0` consistently with `COMPLETED`/`ok: true`.
- `skills/report-to-crash-verify/scripts/execution_jobs.py` now constructs a
  real `DockerExecutor` for both phases when no explicit executor is given
  (optionally with a trusted injected `runner` / `docker_runner`, used by
  tests and simulation only). When an exact `DockerExecutor` is supplied it
  always takes the recipe-aware `prepare_recipe` path with fixed recipe argv
  and the job workspace; it never invokes the placeholder `prepare`.
  Explicit test/synthetic executors remain supported for contract tests and
  are still marked `simulated`/`synthetic`, never `executed_real`.
- Cache identity: `images.derive_keys(..., project_recipe_identity=...)` binds
  the project recipe ID, version and commands digest into the build key (and
  transitively the test key); the job ID and snapshot also carry
  `recipe_version` and `recipe_commands_digest`. Changing either version or a
  fixed command invalidates both keys and the job ID. Caller context is no
  longer an override channel: only trusted recipe defaults are used;
  environment/network, collectors, detectors, unknown keys, a changed
  build_config or non-mapping context are denied with
  `INVALID_CACHE_CONTEXT` before approval or execution. Repeating the exact
  default build_config is accepted and maps to the same identity.
- Finding validation: before any approval, probe, ledger or workspace side
  effect, `submit` reads the current `<run>/state.json` (regular file, no
  symlink, bounded) and rejects any finding ID not present in run state with
  `REJECTED` / `UNKNOWN_FINDING`; missing/malformed/mismatched run state is
  `BLOCKED` / `RUN_STATE_UNAVAILABLE` or `RUN_STATE_MISMATCH`.
- Persistence and sharing: terminal job snapshots (including build/test
  phase commands/statuses, associations, budget and finding IDs) are written
  atomically to `<run>/execution/jobs/<job_id>.json` (`0600`, private `0700`
  directory, same-directory exclusive temp + fsync + replace + dir fsync,
  symlink checks and owner/mode validation on load). Fresh `ExecutionJobs`
  instances in the same process or after restart load terminal jobs eagerly
  and lazily, so a second finding attaches to the existing completed job with
  no new authorization, grant consumption, budget reservation or executor
  invocation. Attachment reloads and merges the latest persisted associations
  under a per-job lock before adding/persisting, so a stale manager cannot
  overwrite another fresh instance's Finding associations. `jobs`/`get`
  reload persisted terminal state and fail closed with `JobsError` on
  registry tampering instead of returning stale or partial snapshots.
  A second distinct plan/config in the same run whose Task-3
  single ledger is bound to another plan/lease returns structured `CONFLICT` /
  `LEDGER_CONFLICT` rather than reusing any result. Loosened permissions or
  symlinked registry/execution paths fail closed with
  `JOBS_REGISTRY_UNSAFE`. This is an in-process/per-run file registry, not a
  Task-8 crash-recovery journal: an interrupted non-terminal job is not
  persisted as completed and durable reconciliation of in-flight attempts
  remains Task 8.
- Workspace cleanup is deferred while any owned container is not proven
  removed (`CLEANUP_PENDING`); the live workspace handle, marker and lock are
  retained. `ExecutionJobs.reconcile(job_id)` retries only the recorded
  owned-container cleanup through the retained executor and, once every
  container is proven removed, retries the same workspace handle; the job
  snapshot then becomes `CLEAN` with reconciled phase commands/status.
  Cross-restart workspace/container reconciliation remains Task 8.
- CLI: `rtc execute --plan-id ID --finding-id ID [--run ID]` and
  `rtc cancel --plan-id ID [--run ID]` (plus common `--project/--output` and
  optional `--endpoint PATH`) resolve project/run identity locally where
  possible and send only closed data fields (`plan_id`, `finding_id`,
  optional `run_id`) to a local Unix-domain controller endpoint via
  `ControllerClient.execute_job` / `cancel_job`. They never import or invoke
  Docker, never self-approve and never fall back to synthetic/local
  execution. With no endpoint, absent socket or unreachable controller they
  return one JSON envelope with `success: false`, `data.status:
  "UNAVAILABLE"`, `data.code: "CONTROLLER_UNAVAILABLE"`, `executed: false`,
  error `CONTROLLER_UNAVAILABLE` and exit code 3; no ledger, job registry or
  workspace is created. Controller responses are still parsed strictly with
  closed allowed keys. Legacy `ControllerClient.execute(plan_id, intent)` and
  `cancel(plan_id)` wire shapes are unchanged.

Task 6 limitations explicitly NOT_RUN or not implemented:

- Real Docker/rootless daemon isolation, real mounts/UID mapping, real
  configure/build/CTest execution, artifact/log collection and real cleanup
  are **NOT_RUN**. The Docker CLI simulator only proves the argv/workspace
  flow contract offline. Do not treat a simulated `COMPLETED` job as
  engineering evidence or a Finding verdict; associations deliberately carry
  no verdict fields.
- No controller daemon, authenticated peer-principal derivation, server-side
  dispatch into `ExecutionJobs`, socket server rate limiting or deployment
  OS-account separation is implemented here. `rtc execute` cannot run a real
  recipe until such a trusted server/backend is deployed; the CLI endpoint
  path and absence behavior are tested with a local one-shot fake socket.
- The persistent registry is not a full durable journal: only terminal jobs
  are persisted, non-terminal crash/restart reconciliation, adopted Docker
  containers and workspace cleanup after a process crash belong to Task 8.
  Cross-instance coordination in one process uses a shared per-job lock with
  atomic files and reload/merge before attach; there is no cross-process
  distributed lock, and simultaneous duplicate execution submissions from
  two fresh instances are not claimed linearisable.
- Workspace leaf permissions (`0777` below the private `0700` parent) and
  real container UID write access are unverified against a live daemon;
  production must validate rootless/rootful mapping and may need a dedicated
  chown/ACL strategy. No real evidence verdict was produced by this task.
