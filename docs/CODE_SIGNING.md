# Code signing policy

Free code signing for the Windows companion is provided by [SignPath.io](https://signpath.io), with a certificate by
[SignPath Foundation](https://signpath.org). The macOS companion, when signed, uses the maintainer's own Apple
Developer ID. Linux builds are not signed; check them against `SHA256SUMS` (see [RELEASING.md](RELEASING.md)).

## What gets signed

Only files built by this repository's `release` workflow (`.github/workflows/release.yml`) on GitHub-hosted runners,
from a release tag on `master`. Nothing built on a personal computer is signed, and no third-party binary is signed
as part of tikontrol.

## Team roles

| Role | Who |
|---|---|
| Committers and reviewers | The repository's maintainers ([GitHub](https://github.com/MatejMa2ur/tikontrol/graphs/contributors)) |
| Approvers | The repository owner ([@MatejMa2ur](https://github.com/MatejMa2ur)) |

Every change reaches `master` through a pull request with CI. Each signing request is approved by hand. Accounts
with these roles use multi-factor authentication on GitHub and SignPath.

## Privacy

The companion makes no outbound connection except to the tikontrol address and router the user configures, and
sends no telemetry. The tikontrol server sends nothing to a third party unless the user turns a feature on (see the
README). This program will not transfer any information to other networked systems unless specifically requested
by the user or the person installing or operating it.
