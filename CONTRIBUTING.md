# Contributing to ReportToCrashVerify

Small, focused contributions are welcome. A clearer error message, a corrected
example or a regression test with invented data is a good first contribution.

## Choose the right channel

- **Ordinary bug or feature idea:** [search existing issues](https://github.com/kwins666/ReportToCrashVerify/issues), then [choose a form](https://github.com/kwins666/ReportToCrashVerify/issues/new/choose). Describe the result you need and what happened instead.
- **Possible security issue in this project:** follow the [security policy](SECURITY.md) before sharing details. Do not send a public pull request with a sensitive fix.
- **Community concern:** see the [code of conduct](CODE_OF_CONDUCT.md).

This is a public repository, not an intake service for third-party vulnerability
reports. Use invented examples, not customer data, real crash inputs, private
source, run directories or logs. Check filenames and screenshots as well as text.

## Make a change

1. Start a topic branch from current `main`. Discuss changes to the CLI contract,
   evidence schemas or stored run format in an issue before a large implementation.
2. Follow the [development setup](README.md#setup-for-development) with Python
   3.11+ and a local virtual environment. The offline examples do not require a
   live host installation or Docker.
3. For a bug fix, add a small synthetic regression that fails before the fix.
   Keep the change focused. If saved runs are affected, describe how an older
   run is read, rejected or migrated. Do not rewrite historical evidence.
4. Update the [user guide](docs/usage.md) and [unreleased changes](CHANGELOG.md#unreleased)
   when user-visible behavior changes. Keep examples portable: use relative paths
   or placeholders instead of local usernames and checkout paths.

## Check your work

The [Offline tests workflow](.github/workflows/offline-tests.yml) runs the full
suite on Ubuntu with Python 3.11 and 3.14 for pushes and pull requests. You can
also start it manually from Actions. Both versions run even if one fails.
Check each job's test log for failures and platform-specific skips. The workflow
uses a read-only repository token and requires no project secrets.
Use a full Git clone for the suite: two compatibility tests read the v0.2.0
commit (`2af9f7e`) via `git archive`. A source ZIP or shallow clone lacks it.

Run from the repository root after setup. For a documentation-only change,
check the affected links and examples and run the relevant tests. For code
changes, run the full suite before requesting review:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/tests:$PWD/skills/report-to-crash-verify/scripts" \
  .venv/bin/python -m unittest discover -s tests -p 'test_*.py' -q
git diff --check
git diff --cached --check
```

See [focused test commands](README.md#tests). Keep fixtures self-contained and
harmless. Tests must not require private credentials or modify a real user profile.
Report skips and checks you could not run separately from passing checks.

## Submit a pull request

Changes to `main` go through pull requests, including documentation updates.
Keep the branch up to date with `main` and wait for both required GitHub Actions
checks: `Python 3.11 / Ubuntu` and `Python 3.14 / Ubuntu`. If `main` advances,
update your branch and wait for checks on the new revision. The README badge
shows the latest push to `main`, not the status of your pull request.

Target `main`. Explain the problem, what changed, and how a reviewer can verify
it. Include a short test summary rather than raw output. Check every commit in
the branch for sensitive material, including files removed by later commits.

Only submit material you have the right to contribute. Unless explicitly stated
otherwise, intentional contributions are made under the [Apache License 2.0](LICENSE),
as described in Section 5. Identify third-party material and preserve applicable
licenses and notices.
