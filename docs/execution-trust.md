# Execution approval trust boundary (v0.3 Task 2)

Status: **offline checkpoint implemented and tested with synthetic records and
an in-process fake controller; no real controller, approval service, user
confirmation channel, revocation service or Docker execution is deployed.**
This document describes the intended boundary and the deployment prerequisites;
it is not a claim that those prerequisites already exist.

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

A real service (planned in Task 5, **not present here**) must bind a local
Unix-domain socket or authenticated loopback/mTLS endpoint reachable only by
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

- No real controller endpoint/process, separate controller OS account, user
  confirmation UI, operator revocation channel, audit log, key rotation/HSM
  custody or Docker integration exists yet; only the library boundary and
  offline tests do.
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
