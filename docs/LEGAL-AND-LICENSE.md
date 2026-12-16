# License, Legal and Third-Party Material Notes

This document explains the repository's current licensing and contributor expectations. It is project documentation, not legal advice and not a guarantee that a deployment complies with every law or contract that may apply.

## 1. Project license

The root LICENSE file contains the MIT License. Read that file as the authoritative license text.

In practical terms, the MIT License is permissive: it allows use, copying, modification, distribution, sublicensing and sale, subject to including the copyright and permission notice in copies or substantial portions. The software is provided without warranty, and the license includes a limitation of liability.

This summary does not replace the license text. If your organization needs a legal interpretation, have qualified counsel review the exact license and use case.

## 2. What the project license does not automatically cover

Do not assume the root MIT License automatically grants rights to:
- third-party packages under their own licenses,
- logos, fonts, icons, screenshots, illustrations or trademarks,
- content copied from websites, documentation, issue trackers or other repositories,
- user-created encrypted package contents,
- external services or hosting providers,
- cryptographic libraries outside their own license terms.

Keep third-party license notices and attribution requirements with redistributed copies. Before adding a dependency or asset, check its origin, license, redistribution conditions, maintenance status, and security advisories.

The PHP development dependencies are declared in composer.json and pinned in composer.lock. The lockfile provides reproducibility; it does not replace checking the upstream package licenses and advisories.

## 3. Copyright and submitted contributions

Only submit material you created or have permission to contribute and license.

At the time this document was written:
- the repository contains no separate Contributor License Agreement (CLA),
- the repository contains no Developer Certificate of Origin (DCO) sign-off process,
- this policy does not assign contributor copyright,
- this policy does not create a separate patent grant beyond rights already applicable under project and dependency licenses.

Contributors should be prepared for accepted code/documentation changes to be distributed under the project license and repository terms. If a formal contributor rights mechanism becomes necessary, maintainers must publish a separate policy and obtain any required agreement before making it mandatory.

## 4. Trademarks and project identity

The project name, product name, logos, and visual identity should not be used in a way that suggests endorsement, official affiliation, or a release guarantee where none exists. The MIT software license is not a general trademark license.

Do not claim that a fork, modified build, or independently hosted service is an official release unless the maintainer has explicitly authorized that statement.

## 5. Privacy and personal data

The application can process account details, IP-related request metadata, package names/metadata, audit events, and user-provided files depending on deployment configuration and enabled workflows.

The operator is responsible for:
- deciding what personal data is collected and why,
- providing required notices and lawful processing grounds,
- setting appropriate retention and deletion periods,
- securing backups and logs,
- controlling administrator access,
- handling data-subject or customer requests,
- reviewing cross-border hosting and processor arrangements,
- assessing breach notification obligations.

Do not assume that encryption alone makes a service compliant with privacy or data-protection law. Server-side V14 mode processes plaintext and credentials on the host. A host operator with sufficient privileges may be able to access data during processing.

## 6. Cryptography and export restrictions

Cryptographic software may be subject to export, import, sanctions, procurement, or sector-specific requirements depending on jurisdiction and use. The project does not provide jurisdiction-specific legal advice or promise that any deployment satisfies those rules.

The operator and redistributor must independently assess applicable legal requirements before distributing or deploying the software.

## 7. Security disclosure

Use the repository's Security Policy for vulnerability reporting. Do not publish private keys, credentials, Recovery Keys, user files, or sensitive reproduction details in public issues.

A passing test suite is not a security certification. Do not market the project as certified, independently audited, or formally compliant unless verifiable evidence supports that exact claim.

## 8. Redistribution checklist

Before redistributing source or binary packages:
- [ ] Include the root MIT license text.
- [ ] Preserve applicable third-party license notices.
- [ ] Verify asset/font/icon license and attribution.
- [ ] Do not include private keys, application secrets, user storage, plaintext, or Recovery Keys.
- [ ] Include accurate format/version and compatibility information.
- [ ] Publish a checksum and, where used, signature with an independently distributed trust root.
- [ ] State material limitations and tested platforms honestly.
- [ ] Review applicable privacy, crypto/export, consumer, and contractual requirements with qualified counsel where needed.
