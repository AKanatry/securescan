# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report privately through GitHub's
"Report a vulnerability" (Security → Advisories) on this repository, or e-mail the maintainers listed in the repository
profile. Include:

* what you found and its impact,
* steps or a proof of concept,
* the version/commit and your deployment configuration (Docker, environment).

You can expect an acknowledgement within 3 working days and a fix or mitigation plan within 14 days for confirmed issues.
Coordinated disclosure is appreciated; reporters are credited unless they prefer otherwise.

## Scope

In scope: the SecureScan API and web application, the Docker image, the analysis engine's handling of untrusted input
(for example crashes, resource exhaustion or code execution while analysing hostile source), authentication and
authorization, and the upload pipeline.

Out of scope: findings that require a malicious administrator or host compromise, missing rate limits on authenticated
read endpoints, and false positives/negatives of the analysis rules (please file those as regular issues).

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.

The platform's threat model and controls are documented in [docs/security.md](docs/security.md).
