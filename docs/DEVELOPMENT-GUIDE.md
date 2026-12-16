# Development Guide

This document explains how to set up a development copy, understand the codebase, run tests, diagnose failures, and make changes without accidentally changing package compatibility or release behavior.

## 1. Supported development environment

Required:
- PHP 8.2 or later.
- PHP extensions Sodium and Zip.
- Composer.
- Node.js for JavaScript syntax and browser compatibility tests.
- Git.

Optional:
- Apache/XAMPP for local web testing.
- PDO MySQL only if you are testing the optional MySQL integration.

Check the environment:

~~~powershell
php -v
php --ini
php -m
composer --version
node --version
git --version
~~~

The CLI PHP and Apache PHP may load different configuration files. Check each separately.

## 2. Clone and install

~~~bash
git clone https://github.com/ElmanCod110/Encryption-tool.git
cd Encryption-tool
composer validate --strict --no-check-publish
composer install --no-interaction --prefer-dist --no-progress
composer audit --no-interaction
~~~

Use composer install for ordinary setup. It installs the exact versions from composer.lock.

Do not run composer update for routine installation. composer update deliberately resolves a new dependency graph and rewrites the lockfile. Use it only for an intentional dependency refresh, review the resulting package changes/advisories, run the complete test suite, and commit the regenerated lockfile.

The project bootstrap validates VERSION and registers the SecurePackage application namespace. Composer's autoload configuration is also present for tooling and package consumers.

## 3. Run locally with Apache/XAMPP

Point Apache's DocumentRoot to the repository's public/ directory. Do not expose the repository root.

The private storage/, config/, dependency files, environment secrets, and signing material must remain outside the web root.

For local HTTP testing only, configure the local Apache process with the actual origin, for example:

~~~apache
SetEnv SPK_REQUIRE_HTTPS 0
SetEnv SPK_PUBLIC_ORIGIN http://127.0.0.1
~~~

Do not use this insecure local setting on an internet-facing deployment. Production must use HTTPS, the exact SPK_PUBLIC_ORIGIN, and a private SPK_NAME_PEPPER secret.

After Apache is restarted, check:
- /health.php
- /health-v13.php
- the main application entry point
- account registration/login
- package creation and restore with disposable data
- browser Console and Network tabs

A .env file is not automatically loaded by the current bootstrap. Configure variables in the process environment or hosting-provider secret settings.

## 4. Code map

| Path | Responsibility |
| --- | --- |
| app/Api/ | Request policy, JSON response, typed HTTP errors, main controller |
| app/Archive/ | Archive scanner, policy, workflow and safe extraction |
| app/Client/ | V13 descriptor |
| app/Crypto/ | V14 cryptographic primitives and stream/hash logic |
| app/Project/ | V14 package lifecycle, archive transport, catalog and deletion |
| app/Security/ | Accounts, sessions, authorization, tokens, limits, secrets |
| app/Storage/ | Upload, chunk, job, audit and atomic filesystem state |
| public/ | Web document root and API front controllers |
| public/client/v13/ | Browser V13 client and worker |
| bin/ | CLI, maintenance, self-check, benchmark, source audit, signing |
| tests/ | Regression, integration, adversarial and compatibility checks |
| config/config.php | Limits, storage paths, security environment |
| VERSION | Application release version |

## 5. Tests and checks

### Fast local checks

~~~bash
composer validate --strict --no-check-publish
composer audit --no-interaction
php bin/self-check.php
php bin/source-audit.php
php tests/CryptoRoundTripTest.php
php tests/V14PackageRoundTripTest.php
php tests/V14RecoveryTest.php
php tests/V14RestoreSafetyTest.php
php tests/ApiRequestPolicyTest.php
php tests/ApiHttpIntegrationTest.php
php tests/CliCredentialExposureTest.php
node tests/BrowserV13RoundTripTest.mjs
~~~

### Full checks

~~~bash
php bin/security-test.php --full
for test in tests/*.php; do php "$test" || exit 1; done
~~~

PHP syntax check:

~~~bash
find app bin public tests -type f -name '*.php' -print0 | xargs -0 -n1 php -l
~~~

JavaScript syntax check:

~~~bash
find public/client -type f -name '*.js' -print0 | xargs -0 -n1 node --check
~~~

On Windows PowerShell, use:

~~~powershell
Get-ChildItem app,bin,public,tests -Recurse -File -Filter *.php | ForEach-Object {
    php -l $_.FullName
    if ($LASTEXITCODE -ne 0) { throw "PHP syntax failed: $($_.FullName)" }
}

Get-ChildItem public/client -Recurse -File -Filter *.js | ForEach-Object {
    node --check $_.FullName
    if ($LASTEXITCODE -ne 0) { throw "JavaScript syntax failed: $($_.FullName)" }
}
~~~

### PHPStan

The root configuration is phpstan.neon.dist at level 7. The latest diagnostic run found 352 existing findings. CI currently reports this scan as non-blocking so existing technical debt does not hide runtime/security regressions. Do not describe the scan as clean. Triage findings and track progress in Issue #42; do not silence whole directories or generate an unreviewed baseline.

## 6. Testing principles

- Use temporary directories with random identifiers.
- Use disposable credentials and file fixtures only.
- Assert both the expected outcome and cleanup/preservation behavior.
- For a failed restore, assert no partial plaintext destination remains.
- For a rejected overwrite, assert the pre-existing content is unchanged.
- For a credential error, assert that the response does not distinguish which secret was wrong unless the API contract explicitly allows it.
- For archive tests, include traversal paths, symlinks, duplicate names, oversized entries, depth limits, malformed central directories, and interrupted cleanup where supported.
- For cryptographic tests, include wrong-key, header tampering, ciphertext tampering, truncated streams, invalid tags, and recovery-key behavior.
- Never put a real secret or user file into a test fixture or test log.

A test that only asserts that an exception occurred may be insufficient. Verify the expected exception class/status and the state of all owned files and destinations afterwards.

## 7. Change boundaries

### API changes

Update docs/API-ERROR-CONTRACT.md, test expected status codes/messages, preserve CSRF/same-origin checks, and ensure unexpected storage/programming failures return generic 500 responses rather than being mislabeled as client errors.

### Filesystem changes

Use ownership checks, safe path normalization, restrictive permissions, no-follow symlink behavior, atomic publication where applicable, and verified cleanup. Do not silently ignore cleanup failure where it could leave plaintext or ambiguous state.

### Cryptographic changes

A cryptographic change is not a formatting-only refactor. Require:
- a written design and threat analysis,
- domain separation and key-lifecycle review,
- nonce and associated-data review,
- format compatibility decision,
- independent known-answer/round-trip/tamper tests,
- recovery tests,
- resource-limit and denial-of-service analysis,
- independent review before release.

Do not change KDF parameters or magic values as part of routine maintenance.

### Browser V13 changes

Keep the V13 format separate from V14. Preserve Web Crypto/worker isolation, test real browsers, and ensure the V13 upload API only receives encrypted package bytes.

### Dependency changes

Update dependencies intentionally, review licenses and advisories, regenerate composer.lock with Composer, run audit and all tests, and explain compatibility impact.

## 8. Code style and implementation expectations

- Keep strict typing and declare strict types in PHP source files.
- Prefer small single-purpose classes and explicit exception types for expected failures.
- Validate untrusted data at the boundary, then pass validated values inward.
- Avoid broad blanket exception handlers that convert server faults into 4xx responses.
- Never return stack traces, absolute paths, passwords, patterns, recovery keys, or raw exception messages to clients.
- Zeroize sensitive variables where the PHP/libsodium lifecycle permits it; do not claim this erases every runtime copy.
- Use the existing configuration for paths and resource limits rather than scattering literals.
- Add comments only where they explain non-obvious security/compatibility decisions.
- Avoid hidden format conversions or parser fallback.
- Update docs and changelog in the same pull request when visible behavior changes.

## 9. Git branch and commit workflow

Use a focused branch from current master:

~~~bash
git fetch origin
git switch master
git pull --ff-only
git switch -c fix/short-description
~~~

Use concise, descriptive commits. Suggested prefixes:
- fix: bug fix.
- feat: backward-compatible feature.
- docs: documentation.
- test: regression coverage.
- ci: workflow/tooling.
- build(deps): reviewed dependency graph/lockfile update.
- security: security control or regression fix.

Do not push directly to master for normal feature work. Do not force-push shared branches without a coordinated reason.

## 10. CI workflow expectations

A pull request may trigger:
- PHP CI matrix for supported versions.
- Windows smoke and file-association checks.
- Client security checks.
- Security and Release Integrity workflow.
- V1 Release Gate.

Always inspect the checks for the exact latest PR head SHA. A green run on a previous commit does not validate later changes. Manual XAMPP, real-browser accessibility, target-host KDF measurement, independent review, and signed-artifact verification must be tracked separately from automated CI.

## 11. Debugging and failure triage

1. Record the exact commit (git rev-parse HEAD) and a clean/dirty worktree state.
2. Record PHP version, loaded php.ini, enabled extensions, and web server version.
3. Reproduce using disposable data and deterministic test steps.
4. Read the failing test and relevant implementation before changing behavior.
5. Capture sanitized output only; remove absolute paths, credentials, recovery keys, plaintext and user identifiers.
6. Fix the root cause and add a regression test.
7. Run the focused test first, then the full relevant suite.
8. Record any environment-specific test as NOT RUN or BLOCKED instead of assuming it passed.

## 12. Before requesting review

- [ ] The change is focused and based on current master.
- [ ] No secrets, generated package contents, storage/, .env, or signing key are committed.
- [ ] Tests cover the new and failure behavior.
- [ ] Existing restore destinations and source data are preserved on failure.
- [ ] API status and error behavior match the documented contract.
- [ ] V13/V14 compatibility has not changed accidentally.
- [ ] Composer lockfile/audit are current if dependencies changed.
- [ ] README/docs/changelog are updated.
- [ ] The PR explains risk, compatibility, migration, and manual tests still NOT RUN.
