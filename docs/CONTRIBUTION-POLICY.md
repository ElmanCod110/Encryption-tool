# Contribution Policy and Project Rules

This document defines how to propose, implement, review, and maintain changes to Secure Package. It applies to code, documentation, tests, packaging, release automation, and platform-specific integrations.

## 1. Project principles

Contributions should preserve these project principles:

1. **Security first:** do not weaken validation, authentication, integrity checks, cleanup, rate limits, or error privacy to make a workflow appear successful.
2. **Compatibility is deliberate:** application versions and serialized package formats are separate contracts.
3. **Fail closed:** malformed or ambiguous input is rejected; do not guess a parser or compatibility mode.
4. **No silent data loss:** do not overwrite existing restore targets or delete the only plaintext source after a failed package build.
5. **Evidence over claims:** mark checks PASS only when they were actually run on the commit being reviewed.
6. **Small, reviewable changes:** keep unrelated refactors, UI features, security changes, dependency updates, and format changes separate.
7. **Documentation is part of the change:** user-visible behavior and operational requirements must be documented.

## 2. Who can contribute

Bug reports, documentation corrections, tests, code improvements, and security reports are welcome. A contributor must have the right to submit every file, patch, test vector, image, dependency, and document they propose.

Do not submit:
- code copied from a source whose license does not permit the proposed use,
- private or employer-owned code without permission,
- credentials, production data, encrypted user packages, recovery keys, or signing keys,
- malicious test payloads designed to harm systems outside an authorized test environment,
- dependencies with unclear provenance or incompatible licensing.

## 3. Before opening an issue

Search existing issues, pull requests, changelog, and documentation first.

Use a bug report when behavior is broken. Include:
- application version and exact commit where possible,
- PHP/OS/browser versions,
- required extensions,
- minimal reproduction steps,
- expected and actual behavior,
- relevant test output after removing secrets,
- whether the problem is reproducible with disposable data.

Use a feature request for a new capability. Describe the user problem, expected workflow, roles/permissions, error behavior, compatibility impact, and acceptance criteria.

Use a security report for suspected vulnerabilities. Do not publish sensitive reproduction details publicly; follow SECURITY.md.

## 4. Branch and pull request rules

- Create a focused branch from the current master.
- Do not submit routine changes directly to master.
- Use a descriptive branch name such as fix/archive-cleanup, docs/deployment-guide, or feat/package-expiry.
- Keep each PR focused on one coherent outcome.
- Link the relevant Issue.
- Explain what changed, why it changed, how to test it, and which platforms were not tested.
- Include automated regression tests for changed behavior.
- Update docs and changelog for user-visible changes.
- Do not mark a PR ready when known release blockers are still being represented as resolved.
- Do not merge a PR merely because it has green CI; review scope, diff, compatibility, manual testing and security impact too.

### PR description template

~~~markdown
## Problem
What user or maintenance problem does this solve?

## Change
What was changed and why is this the smallest safe solution?

## Compatibility
Does this affect APIs, package bytes, extensions, stored data, browser behavior, or deployment?

## Tests
List exact commands and linked CI runs for the current PR head.

## Manual checks
List PASS / FAIL / BLOCKED / NOT RUN for Windows, XAMPP, real browsers, and target hosting where applicable.

## Risks and rollback
What could fail, how would it be detected, and how can the change be reverted safely?
~~~

## 5. Commit message guidance

Use clear subject lines with an optional conventional prefix:
- fix(api): distinguish storage failures from invalid input
- feat(packages): add explicit expiry control
- test(restore): reject existing destination
- docs(operations): explain backup verification
- ci(windows): exercise CLI restore
- build(deps): refresh Composer lockfile

Do not create empty commits, artificial activity, or unrelated formatting-only changes to inflate contribution history.

## 6. Code rules

- PHP source uses strict types.
- Use PHP 8.2-compatible language/runtime features unless the documented minimum is deliberately changed.
- Keep Sodium and Zip as required server capabilities.
- Keep PDO MySQL optional unless a deliberate architecture decision changes that.
- Validate all untrusted request, archive, package, path, identifier, and metadata values.
- Use configured resource limits.
- Use typed exceptions where callers need different status/cleanup behavior.
- Keep public error messages generic when internal detail may expose paths, credentials, or implementation state.
- Keep storage private and use existing storage abstractions.
- Treat symlinks, path traversal, races, partial writes, and cleanup failures as security-relevant.
- Never silently ignore failure to clean partially restored plaintext or sensitive temporary data.
- Prefer tests that prove both failure and post-failure filesystem state.

See Development Guide for setup and commands.

## 7. Cryptography and format policy

Cryptographic and package-format changes require a separate design proposal before implementation.

A proposal must include:
- threat model and attacker capabilities,
- serialized byte grammar and canonicalization rules,
- key generation, derivation, separation, wrapping, and zeroization lifecycle,
- nonce and associated-data construction,
- integrity verification ordering,
- KDF resource cost and denial-of-service implications,
- limits for headers, manifests, files, chunks, archive entries, and nesting,
- recovery behavior,
- migration/legacy-reader strategy,
- compatibility fixtures and adversarial tests,
- independent review plan.

Never:
- rename an extension while leaving bytes unchanged,
- change a magic value or version field without a format migration plan,
- silently fall back between V13 and V14 parsers,
- rewrite the header of an existing package as a migration,
- lower KDF cost solely to improve benchmark numbers,
- claim server-blind encryption for server-side V14 mode.

V13 and V14 remain distinct until a reviewed compatibility decision explicitly changes them. PR #38 proposes a breaking transition to a stable binary format; it is not an ordinary refactor and must remain separate from routine maintenance.

## 8. API and data rules

- Preserve CSRF and same-origin requirements for mutating browser requests.
- Preserve owner checks and authorization boundaries.
- Keep 401/403/404/409/410/413/415/422/429/500 behavior aligned with API-ERROR-CONTRACT.md.
- Do not convert an unexpected filesystem or programming failure into an ordinary 4xx response.
- Do not reveal whether a private package belongs to another account where the API contract intentionally hides that distinction.
- Maintain no-overwrite restore behavior.
- Treat account, token, catalog, audit and upload records as private application state.

## 9. Tests and evidence

Run focused tests first, then relevant full workflows. Common commands:

~~~bash
composer validate --strict --no-check-publish
composer install --no-interaction --prefer-dist --no-progress
composer audit --no-interaction
php bin/self-check.php
php bin/source-audit.php
php bin/security-test.php --full
php tests/CliCredentialExposureTest.php
node tests/BrowserV13RoundTripTest.mjs
~~~

For each test, identify:
- exact commit SHA,
- command or workflow URL,
- environment and versions,
- observed result.

A CI run on an earlier commit does not prove the latest PR head. A Linux automated test does not prove Windows ACL behavior. A Windows runner does not prove the target shared-hosting memory budget. A browser syntax check does not prove real-browser accessibility.

The PHPStan level-7 scan currently reports existing technical debt and is non-blocking. Do not describe it as clean. Track findings in Issue #42 and reduce them without blanket suppressions.

## 10. Review requirements

Reviewers should inspect:
- correctness and scope,
- authorization and data ownership,
- data loss and rollback behavior,
- error/status contract,
- secret exposure in responses/logs/tests,
- path traversal and symlink handling,
- compatibility and migrations,
- dependency license/advisory impact,
- test quality,
- documentation consistency.

A cryptographic format change, security boundary change, or release-signing design should receive review from someone other than its author before public release.

## 11. Documentation ownership

Update the right documentation in the same PR:
- user operation: PROJECT-GUIDE.md or CLI guide,
- developer workflow: DEVELOPMENT-GUIDE.md,
- contribution/review rules: this document,
- deployment, backup and maintenance: OPERATIONS-AND-RECOVERY.md,
- formats/migration: FORMAT.md, MIGRATION.md, VERSIONING.md,
- status/error semantics: API-ERROR-CONTRACT.md,
- release validation: RELEASE-QA.md and the manual validation runbook.

Do not copy the same detailed instructions into multiple documents; link to one source of truth.

## 12. License and contributor rights

The repository currently includes the MIT License. Contributors should only submit work they have the legal right to license under the project terms.

At the time this policy was written, the repository does not define a separate Contributor License Agreement (CLA) or Developer Certificate of Origin (DCO) process. This document does not assign contributor copyright or create a separate patent grant. If the project later needs a formal CLA/DCO, it must be introduced as a separate, clearly reviewed policy before requiring signatures.

Third-party libraries, fonts, icons, fixtures and copied documentation must retain applicable notices and licenses. See LEGAL-AND-LICENSE.md.

## 13. Community standards

Be respectful, specific, and constructive. Critique code and decisions, not people. Do not publish personal information, harass contributors, threaten maintainers, or use issues/PRs for unrelated promotion. Maintainers may close duplicate, spam, abusive, unsafe, or out-of-scope contributions with an explanation where practical.

## 14. Release authority

A merge is not a release. A green workflow is not a certification. A release requires:
- explicit release approval,
- reviewed dependency lockfile and audit,
- passing CI for the exact release commit,
- manual Windows/XAMPP and real-browser checks,
- target-host resource measurements where the format requires them,
- independent security review where appropriate,
- signed artifact verification with an independently distributed trust root,
- accurate release notes and documented remaining limitations.

Do not create or publish a release tag unless the release requirements are met.
