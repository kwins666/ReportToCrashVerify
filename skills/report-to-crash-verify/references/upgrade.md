# Upgrades, rollback, and legacy installations

This page covers the package lifecycle for a portable Linux Skill and the
separate compatibility rules for old installer-managed copies. It does not
authorize unrestricted host changes or downloads. The Skill is offline by
default; the host checks upgrades only after an explicit user request. There is
no built-in update/check command in this CLI and no background updater. Do not
invent commands or silently fetch anything.

## Portable package lifecycle

### Check whether an upgrade exists

Ask the user before any network access. With authorization, the host may read
the official `kwins666/ReportToCrashVerify` GitHub Releases metadata and
compare it with this package's `VERSION`/`portable.json`. Official assets are
per-architecture Linux archives (`linux-arm64` or `linux-x64`); a macOS archive
is not part of this release. Do not choose a draft, platform-incompatible, or
unverified source, and do not treat a newer tag as permission to download or
replace anything. Present current version, target version, platform, source,
and impact; wait for explicit confirmation before downloading or installing.
Prerelease candidates and stable releases are distinct: this Skill must not
silently upgrade or downgrade between them.

Maintainers with a trusted source checkout can use the separate repository
tool `tools/portable_update.py` for read-only preflight. It is not bundled or
required for this Skill. Only `--check` permits a GitHub query. Supply the
legacy manifest explicitly if one exists; never infer exclusive ownership
from the portable marker. An available update is not a verified download.

### Manual replacement with verification and rollback

The normal update is a whole-directory replacement; it **does not migrate** or
rewrite previous runs, reports, project workspaces, or user configuration. It
also does not run implementation scripts from the downloaded archive.

1. Stop active reviews and ensure no writer is using the Skill/run. Preserve
   user data and project workspaces outside the package. Take a backup of the
   installed package directory.
2. Download only the official archive matching the machine and the accompanying
   `SHA256SUMS` from the authorized Release. Verify provenance first using the
   Release attestation and GitHub artifact attestation (for example
   `gh attestation verify` against the project repository/workflow and source
   digest, and `gh release verify-asset` once the release is immutable-enabled).
    Then verify checksums (`sha256sum --ignore-missing -c SHA256SUMS`, requiring
    an explicit OK for the chosen archive) in a directory containing
   only the downloaded files. Never use a checksum file from an unverified
   separate source as identity proof.
3. Extract into a temporary directory outside the live Skill directory and
   inspect the single top-level `report-to-crash-verify/` directory. Confirm
   `bin/rtc` is executable, `runtime/python/` and `SKILL.md` are present, and
   the archive matches the intended architecture/version. Do not execute code
   or install dependencies from the downloaded archive before verifying it.
4. Move the old directory aside to a backup name and move the verified new
   directory into place. Use atomic rename on the same filesystem where
   possible. Restart or refresh the host session so it discovers the new Skill
   directory, then run a harmless check such as `bin/rtc` with the documented
   read-only `validate` or `status` for an existing run. Do not launch a review
   writer while replacing files.
5. If extraction, verification, startup, or the smoke check fails, stop and
   restore the old directory from the backup. Keep failed/partial directories
   isolated; do not leave two different versions active at the same Skill
   path. Clean up only confirmed temporary copies you created.

Never put a portable directory over a legacy installer-owned directory or
delete unknown files. A package directory may be read-only; replacement is a
host/user operation outside the Skill's normal run path. The launcher itself
never updates, downloads, or modifies the package.

### Run-format and historical-report compatibility

Do not hand-edit or auto-migrate old runs. A run records its own version and
environment when initialized; new runs normally record the package version
from the installed `VERSION` (a candidate build records its candidate version,
and a later stable package records its stable version). Use `status` and
`validate` for read-only checks. A `0.2.0` report may return `REPORT_STALE`;
keep the original and validate with the matching old CLI. Do not run `report`
as a migration check: it can replace old artifacts and their manifest. Historical
Chinese summary headings are preserved: runs recorded `0.2.0` keep the old
`v0.3` heading, `0.4.0-rc.1` keeps `v0.4.0-rc.1`, and `0.4.0` keeps `v0.4.0`.
No new run format is silently assigned to old data. DQM v1 remains an explicit
experimental opt-in for new runs; upgrading the package does not enable it for
old runs. If a run is bound to a stale source baseline, use the documented
`rtc validate`/`rtc resume` flow in [`configuration.md`](configuration.md), not
manual state edits. For old DQM trial bindings, back up a copy and follow the
release's documented migration notes; never generalize that migration to
unrelated validation errors.

## Legacy installer-managed installations

Before the portable package, the repository used an installer and a per-user
virtual environment. Those installations remain as compatibility targets for
the historical releases `0.2.0`, `0.4.0-rc.1`, and `0.4.0`; this v0.5.0
package does not manage them and they are not required for portable use.
Keep the two modes separate: a legacy manifest, `install.json`, virtual
environment, or old installer command is never the portable Skill's runtime
lookup.

For a legacy copy, the manifest is `~/.report-to-crash-verify/install.json`.
Its `runtime.python` field names the legacy isolated virtual-environment
interpreter and `skill_path` names the installed Skill directory; the CLI entry
is `<skill_path>/scripts/rtc.py`. The virtual environment is under
`~/.report-to-crash-verify/runtime/.venv/`; user configuration at
`~/.report-to-crash-verify/config/config.yaml` is preserved across upgrades.
Use those paths only for an actually legacy-managed install.

The old installer (`install.sh`/`uninstall.sh` in the source repository) is a
legacy compatibility tool, not part of the portable package. The install and
upgrade examples below require the `v0.4.0` checkout, not portable source:

```bash
./install.sh --platform dsh --dev       # development: symlink the whole skill directory
./install.sh --platform dsh             # formal: atomic copy of the skill directory
./install.sh --doctor [--json]          # read-only file/runtime/host checks
./uninstall.sh --platform dsh           # remove only manifest-owned files
```

Run these only with explicit user authorization for the target HOME/DSH. Tests
and isolated verification must pass `--home` and `--platform-dir` into a
temporary sandbox with controlled `PATH` tools; **NEVER** mutate the real
`$HOME`/`~/.dsh` in tests. For legacy operation the installer prefers `uv`
when available; if `uv` is absent it uses `venv + pip`. If a found `uv` fails,
the error is reported and there is no silent fallback to system Python or
network installation without authorization. The old `--doctor` checks files on
disk only and never launches DSH; it cannot prove a running session loaded the
Skill (`host_loaded: not_verified`). Only DSH `0.3.0-rc.4` was verified/adapted
by that legacy installer; Claude Code and Codex were not claimed compatible by
it. Automated installer tests use fake backends in temporary HOMEs; each real
installation must be checked separately.

Migration is deliberate, never automatic: after explicit authorization and a
backup, remove the legacy-managed program only with the matching old
`uninstall.sh` (it removes only manifest-owned Skill/runtime files and preserves
user config), then place the verified portable directory in the host's Skill
location. Do not reuse or rewrite the legacy manifest, do not place portable
files over owned legacy paths, and stop on conflicts rather than overwriting.
Uninstall the portable package is the reverse host operation: remove only the
confirmed portable directory, leaving earlier runs, project workspaces, and
user configuration untouched. If a legacy manifest claims the same path, stop
and resolve the ownership conflict before continuing.

## Trust and release version notes

Checksums (`SHA256SUMS`) establish byte integrity against a list, not publisher
identity by themselves; they must be accompanied by the verified artifact and
Release attestations described above. Candidate/stable release notes state the
exact supported targets and known limits. The PyYAML wheel provenance gap is a
known upstream gap; final package attestation, Release verification, and final
checksums govern the distributed bytes, and no claim of verified wheel
provenance is made. Never publish or install a package whose verification
failed.
