# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report them privately through [GitHub Security Advisories](https://github.com/AhmedHdeawy/querith/security/advisories/new). Include steps to reproduce and the Querith version.

You'll get a reply within 7 days. Fixes for confirmed issues are released as soon as possible and credited in the release notes, unless you prefer otherwise.

## Scope

In scope: any way to bypass Querith's protections, for example:
- writing through a read-only connection
- reading denied tables or columns
- getting unmasked values for masked columns
- skipping write approval
- editing the audit log without `querith audit verify` noticing
- defeating SSH host-key checks

Out of scope: issues that need control of the config file or the local machine, and anything the database user's own permissions already allow. Querith is a safety net on top of read-only database users, not a replacement for them.
