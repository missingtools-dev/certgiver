# Security Policy

CertGiver handles private keys and certificate authorities, so we take security reports seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability):
open the repository's **Security** tab and choose **Report a vulnerability**
(direct link: <https://github.com/missingtools-dev/certgiver/security/advisories/new>).

Please include:
- the CertGiver version (shown in the startup log) and how it is deployed,
- steps to reproduce, and the impact you expect (e.g. key disclosure, privilege escalation),
- any suggested fix, if you have one.

We will acknowledge the report, keep you informed while it is investigated, and credit you in the
advisory unless you prefer otherwise.

## Supported versions

Security fixes are made for the latest release only.

## Scope

In scope: the CertGiver application (backend, web UI, Docker image build).
Out of scope: OpenSSL, the base image and other third-party components (please report those
upstream), and deployments that ignore the security notes in the README (for example exposing
the container without TLS, or running with `PRIVATE_KEY_DOWNLOADS=ADMIN_ONLY` permanently).
