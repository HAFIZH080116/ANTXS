# Temporary Dependency Risk Acceptance

**Status:** TEMPORARY RISK ACCEPTANCE
**Project:** ANTXS v1.1.0
**Review date:** 2026-12-23

## Accepted advisory

- Package: Pillow
- Installed version: 13.0.0
- CVE: CVE-2026-137940
- GHSA: GHSA-rr9w-vmjp-9cg9
- Severity: Moderate (CVSS 5.7)
- Dependency path: ReportLab -> Pillow
- Expiry: 2027-01-07 23:59:59 UTC

Official advisory:
https://github.com/advisories/GHSA-rr9w-vmjp-9cg9

## Scope

This exception applies only when all of these conditions hold:

1. Exactly one dependency vulnerability is reported.
2. The package is pillow, version 13.0.0.
3. The advisory matches the CVE or GHSA above.
4. No patched version is reported by the advisory service.
5. Pillow is required through ReportLab only.
6. The exception has not expired.

Any additional vulnerability, changed package version,
changed dependency path, available fix, or expired
exception causes the audit to fail.

## Risk statement

The current ANTXS reporting implementation does not
directly invoke PIL.ImageMath integer division or modulo.

This does not eliminate the risk of an installed vulnerable
dependency or guarantee safety for downstream consumers.

Do not describe this dependency graph as vulnerability-free.

## Mitigation and follow-up

- Monitor the official Pillow advisory.
- Review the installed dependency graph.
- Upgrade to a fixed Pillow release when available.
- Remove this exception immediately after remediation.
- Revalidate the complete dependency audit.

## Expiry enforcement

The exception expires at:

2027-01-08T00:00:00Z

The CI audit must fail after this timestamp.
