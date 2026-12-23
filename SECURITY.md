# Security policy

This policy covers **ReportToCrashVerify itself**, including its installer,
local data handling and exported reports. It is not a channel for reports about
software reviewed with this project. Contact that software's maintainers instead.

## Reporting privately

**Do not post sensitive details in a public issue, pull request, commit or attachment.**

1. Check the repository's [Security page](https://github.com/kwins666/ReportToCrashVerify/security).
   If **Report a vulnerability** is available, use that private form.
2. If the button is absent, no private GitHub intake is available. This project
   does not list a public reporting email. If you are comfortable making your
   GitHub username and request public, you can [request a private contact channel](https://github.com/kwins666/ReportToCrashVerify/issues/new?template=contact.md).
   Leave the generic title and text unchanged. **This request is public, not a
   private report.** Otherwise, wait for a private channel.
3. Share details only after verifying a private channel with the maintainer.
   Do not use a contact address posted by an unverified commenter.

## What to include privately

- The affected version or commit, operating system and component.
- The expected protection, observed behavior and potential impact.
- A short, redacted description using synthetic data if possible.

Do not send credentials, private repositories, raw workspaces, third-party
reports or executable attachments. If a credential was exposed, revoke or rotate
it with its provider; deleting a public comment alone is not sufficient.

## Version and support scope

Identify whether you used a [tagged version](https://github.com/kwins666/ReportToCrashVerify/tags)
or a development commit on `main`. There is no published backport schedule or
guaranteed response time. See the [known limitations](README.md#known-limitations-and-acceptance-status)
for the boundaries of the development controller and offline workflow.
