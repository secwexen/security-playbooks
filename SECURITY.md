# Security Policy

Security Playbooks values responsible disclosure and safe, ethical security research.    
This document outlines the security policy for reporting vulnerabilities, response expectations, and support commitments.

## Reporting a Vulnerability

If you discover a security vulnerability in Security Playbooks, please report it responsibly.

- **Preferred method**: Open a [private GitHub Security Advisory](https://github.com/secwexen/security-playbooks/security/advisories/new)

> [!IMPORTANT]
> Do **not disclose security issues publicly** until a fix or mitigation has been released.

## Response Expectations

- **Initial response**: We aim to respond within 24 business hours
- **Fix or mitigation**: Within 7-14 days for critical issues, longer for non-critical
- **Security issues** will be tracked via a ticket system or CVE where applicable
- **Coordinated disclosure** will be handled in collaboration with the reporter

## CVE Process

Where applicable, security vulnerabilities may be assigned a **CVE (Common Vulnerabilities and Exposures)** identifier.

We will coordinate with the reporter to request and publish CVEs for confirmed issues, ensuring transparency and industry-standard tracking.

## Supported Versions

The project is currently in pre-release. Security fixes are prioritized for the `main` branch and the latest published release. Older pre-release releases may not receive backported fixes.

| Version        | Supported                              |
| -------------- | -------------------------------------- |
| Latest release | Yes                                    |
| `main` branch  | Yes                                    |
| Older versions | No, unless maintainers state otherwise |

Use the exact version and commit from `git describe --tags --always` in reports.

## Legal Notice

Unauthorized testing or exploitation may violate applicable laws and regulations. Ensure you have explicit permission before performing any security testing.

Security Playbooks, its authors, and contributors assume no responsibility or liability for any misuse, damage, or legal consequences arising from the use of this software.
Users are solely responsible for ensuring compliance with all applicable laws, regulations, and organizational policies.

## Credits

We appreciate responsible disclosure and will acknowledge reporters when appropriate.
