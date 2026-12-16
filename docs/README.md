# Documentation Index

This directory is the maintained technical and operational reference for Secure Package. Start with the Project Guide, then follow the document for the task you are performing.

## Start here

| Document | Audience | Purpose |
| --- | --- | --- |
| [Project Guide](PROJECT-GUIDE.md) | Everyone | What the application is, how the parts fit together, which package formats exist, and how users should operate them |
| [Development Guide](DEVELOPMENT-GUIDE.md) | Developers | Local setup, repository layout, workflows, tests, debugging, and safe change procedures |
| [Contribution Policy](CONTRIBUTION-POLICY.md) | Contributors and maintainers | Issues, pull requests, code review, testing, compatibility, security-sensitive changes, and contribution boundaries |
| [Operations and Recovery](OPERATIONS-AND-RECOVERY.md) | Operators | Deployment, configuration, storage, backup, cleanup, incident handling, and release operations |
| [License and Legal Notes](LEGAL-AND-LICENSE.md) | Users and contributors | MIT license summary, third-party notices, contribution rights, and legal/compliance boundaries |

## Security and package formats

| Document | Purpose |
| --- | --- |
| [Threat Model](THREAT-MODEL.md) | Assets, adversaries, security goals, assumptions, and residual risks |
| [Security Engineering](../SECURITY-ENGINEERING.md) | Security engineering principles and implementation expectations |
| [Security Policy](../SECURITY.md) | How to report security issues safely |
| [V14 Format](FORMAT.md) | The active legacy server package format and its binary/container structure |
| [Migration Notes](MIGRATION.md) | V13/V14 compatibility rules and explicit migration boundaries |
| [API Error Contract](API-ERROR-CONTRACT.md) | Expected HTTP status codes, public messages, and cleanup expectations |

## Deployment and release

| Document | Purpose |
| --- | --- |
| [Deployment Guide](DEPLOYMENT.md) | Web root, runtime, configuration, storage, and production deployment |
| [CLI Usage](CLI-USAGE.md) | Safe standalone V14 package creation and restoration |
| [Manual Release Validation](MANUAL-RELEASE-VALIDATION.md) | Detailed XAMPP, Windows, browser, target-host, and signing checks |
| [Release QA Matrix](RELEASE-QA.md) | Automated and manual release evidence, with PASS/FAIL/NOT RUN status |
| [Release Procedure](RELEASE-PROCEDURE.md) | Signing, independent trust-root verification, packaging, and publication |
| [Versioning Policy](../VERSIONING.md) | Relationship between application version, package formats, tags, and releases |
| [Release Notes](RELEASE-NOTES.md) | User-facing release summary |
| [Changelog](../CHANGELOG.md) | Chronological verified changes |

## Support and project participation

- Read [Support](../SUPPORT.md) before opening a general support request.
- Read [Contribution Policy](CONTRIBUTION-POLICY.md) and [Contributing](../CONTRIBUTING.md) before submitting code.
- Read [Security Policy](../SECURITY.md) before reporting a possible vulnerability.
- Read [License and Legal Notes](LEGAL-AND-LICENSE.md) before redistributing or incorporating the project.

## Documentation rules

- The root VERSION file is the application version source of truth.
- Package format identifiers are compatibility contracts and are not synonyms for the application version.
- A green CI workflow documents only the checks actually run on that exact commit.
- Manual tests remain NOT RUN until a person performs them and records evidence.
- Do not copy passwords, patterns, recovery keys, private signing keys, plaintext, or production records into documentation, issues, or screenshots.
- When behavior changes, update the relevant operational or technical document in the same pull request.
