# Security policy

## Supported versions

Security fixes target the latest `main` revision and latest pre-release. Older
revisions and pre-releases are not supported. This policy is not a production
readiness or long-term support commitment.

## Report a vulnerability privately

Use GitHub private vulnerability reporting for
[cwj2001/cellglen](https://github.com/cwj2001/cellglen): open the repository's
**Security** tab, then select **Report a vulnerability**. GitHub offers this
form only for public repositories; the maintainer enables it when the
repository is published, before this policy applies to outside reporters.
While the repository is private, collaborators report through a private
message to the responsible maintainer, [@cwj2001](https://github.com/cwj2001),
never through issues or pull requests.

Include:

- Affected source revision or pre-release and relevant component versions.
- The affected interface and deployment prerequisites, with a concise impact
  description and expected versus observed behavior.
- Minimal reproduction steps or a proof of concept using synthetic data in an
  environment you own or are authorized to test.
- Sanitized logs, timestamps and any suggested mitigation, if available.

Do not post exploit details in public issues or pull requests. Do not include
live credentials, private keys, tenant data, guest memory/disks or unredacted
sensitive diagnostics, even in the private report. Coordinate any necessary
sensitive-material transfer and public disclosure with the maintainer through
the private report.

There is no response or remediation SLA yet. Private reporting does not
authorize testing systems you do not own or disrupting other users.
