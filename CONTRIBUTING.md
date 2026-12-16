# Contributing to Secure Package

Thank you for considering a contribution. Secure Package handles cryptographic package data, authentication, archive parsing, filesystem state, and release integrity. Changes in these areas need focused tests and careful compatibility review.

## Start here

Read these documents before making a change:

1. [Documentation index](docs/README.md)
2. [Project Guide](docs/PROJECT-GUIDE.md)
3. [Development Guide](docs/DEVELOPMENT-GUIDE.md)
4. [Contribution Policy and Project Rules](docs/CONTRIBUTION-POLICY.md)
5. [License and Legal Notes](docs/LEGAL-AND-LICENSE.md)

For a suspected vulnerability, follow [SECURITY.md](SECURITY.md) instead of posting sensitive details in a public issue.

## Minimum development environment

- PHP 8.2+
- Sodium and Zip PHP extensions
- Composer
- Node.js for browser compatibility tests
- Git

Install the committed dependency graph:

~~~bash
composer validate --strict --no-check-publish
composer install --no-interaction --prefer-dist --no-progress
composer audit --no-interaction
~~~

Do not run composer update for ordinary setup. It changes the resolved dependency graph and lockfile.

## Core checks

~~~bash
php bin/self-check.php
php bin/source-audit.php
php bin/security-test.php --full
php tests/CliCredentialExposureTest.php
node tests/BrowserV13RoundTripTest.mjs
~~~

Also run PHP/JavaScript syntax checks and the tests related to the files you changed. Report exact commands and results. Do not mark unrun manual tests as passed.

## Pull request expectations

- Work on a focused branch based on current master.
- Explain the problem, implementation, compatibility impact, and rollback risk.
- Link the relevant Issue.
- Include regression tests for changed behavior.
- Update the right documentation and changelog.
- Never commit secrets, user files, generated package contents, runtime storage, or private signing material.
- Do not silently change package formats, magic values, extensions, or legacy-reader behavior.
- Do not weaken tests or suppress findings merely to make CI green.

The detailed policy, review checklist, commit guidance, legal/contributor rules, and cryptographic change requirements are in [docs/CONTRIBUTION-POLICY.md](docs/CONTRIBUTION-POLICY.md).

## Support and conduct

Be respectful, specific, and constructive. For bug reports and support requests, use [SUPPORT.md](SUPPORT.md). For vulnerability reports, use [SECURITY.md](SECURITY.md).
