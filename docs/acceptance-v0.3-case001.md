# case-001 debug-ASan and attribution follow-up (2026-12-21)

Status: **scoped developer-side acceptance evidence; not a v0.3 release and
not approval to begin other real executions or installation.**

This follow-up supplements the [2026-12-20 offline remediation
record](acceptance-v0.3.md). It does not replace its release status or its
remaining gates. Evidence was produced from the product code at `d93a093`;
subsequent documentation changes do not alter that code.

## Verified scope

- One authorized manual rerun of the existing `case-001`: preserved curl
  7.73.0 source, benign wildcard-skip probe, 100000 generated entries, an
  8192 KiB stack limit and `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1`.
- The prior toolchain image was absent after restoring the local Docker
  runtime. A new image/container was created from the archived Dockerfile and
  isolated with no network, a read-only root, temporary `/tmp` and `/work`,
  3 GiB memory, four CPUs, 128 PIDs and 1024 open files. The Dockerfile was
  preserved, but current Debian packages were installed; bit-for-bit equality
  with the earlier image is not claimed.
- The rebuild enabled curl's debug build and contained DWARF information.
  `addr2line -f -C -i` resolved the `wc_statemach` symbol to
  `/work/curl/lib/ftp.c:3795`. Explicit setting of the debug-memory and
  resolver switches preserved the original feature summary. The same debug
  build was used for the target and control runs.
- The target run reproduced `AddressSanitizer: stack-overflow` with 249
  frames. `CASE001-DYNAMIC-004` archives the raw result; its exact bounded
  report excerpt contains the first 20 frames, no tail frames and 229 omitted
  frames. Nine of those 20 frames carry libcurl source locations, including
  `lib/ftp.c:3837`, `lib/ftp.c:3857`, and `lib/ftp.c:3895`. Its record digest
  is `4707987ebff96d55199ec0521ceb5aac9218c2be0cc30d35960647ae9563464a`.
  The preceding `CASE001-DYNAMIC-003` record and original raw log were not
  changed.
- A 200-entry control run with the debug build completed normally. The
  preserved verdict for `FIND-001` remains `CONFIRMED` on `DYNAMIC_ONLY`
  evidence at `HIGH` confidence.
- A fresh blind-attribution reviewer was instructed to read only the role
  brief and anonymized bundle. It returned `TARGET` at `HIGH` confidence. The
  executor opinion was recorded separately and compared after the blind
  result; both gave `TARGET`/`HIGH`, so the recorded review state is
  `AGREED`. Public wording differed while ownership and confidence agreed.
- The regenerated zh-CN report exposed the bounded 20-frame projection and
  attribution summary without raw callback lines or private opinion fields.
  Read-only validation returned 27 passing checks and no issues.

## Limits

- One developer-selected case and one manual developer-side execution establish
  nothing about general target coverage, other sanitizers, robustness against
  adversarial inputs, or correctness of other findings.
- The attribution review used prompt/context isolation in a fresh subagent;
  it was not an OS-isolated reviewer sandbox or a full agent-behavior suite.
- This was not execution through the product controller, an installer
  acceptance run, a browser acceptance test, or a released-runtime check.
- These statements do not revise the release decision: no v0.3 tag, remote
  push, or claim of complete real-runtime validation is made here.
