# Security policy

## Supported versions

CellGlen v0.1.0 is the supported release. Security fixes also target the current
`main` branch. Other releases and pre-releases are not supported.

## Report a vulnerability privately

Use GitHub private vulnerability reporting for
[cwj2001/cellglen](https://github.com/cwj2001/cellglen): open the repository's
**Security** tab and select **Report a vulnerability**. If that option is
unavailable, ask [@cwj2001](https://github.com/cwj2001) for a private reporting
channel without posting details of the vulnerability.

Include:

- The affected CellGlen release or commit and relevant component versions.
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

The project does not guarantee a response or remediation time. Private
reporting does not authorize testing systems you do not own or disrupting
other users.
