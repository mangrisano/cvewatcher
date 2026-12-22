# Security Policy

## Supported versions

Security fixes go into the latest release. Older releases do not get
backports, so upgrade to the latest one before reporting.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately on GitHub:
[**Report a vulnerability**](https://github.com/mangrisano/cvewatcher/security/advisories/new)
(the repository's *Security* tab, then *Advisories*). Only the maintainers can
read the report.

Include, as far as you can:

- the version (at the foot of the dashboard's sidebar, or `GET /health`) and
  how you run it (Docker image, Compose, from source);
- the steps or a request that reproduce the problem;
- what an attacker gains, and what access they need first.

Leave out real credentials, tokens and other people's data.

The fix and the advisory are prepared with you in the private report and
published together. You are credited in the advisory unless you prefer not to
be.

## Scope

In scope: the code in this repository and the published container images
(`ghcr.io/mangrisano/cvewatcher`, `micheleangrisano/cvewatcher`).

A vulnerability in a dependency is best reported to that project; tell us too
if CVE Watcher makes it exploitable. A wrong or missing CVE match is not a
security problem: open a
[normal issue](https://github.com/mangrisano/cvewatcher/issues).

## Checking the images

Releases after 2.14.1 are signed and carry an SBOM: see
[Verifying the image](README.md#verifying-the-image).
