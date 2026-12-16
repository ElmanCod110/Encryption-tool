# Manual Release Validation Runbook

This runbook covers validation GitHub Actions cannot perform on your actual Windows/XAMPP installation, target hosting plan, or installed browsers. It applies to the current V14 server package and the separate Browser V13 compatibility implementation.

**Do not use production files, real customer data, or production credentials.** Use a disposable checkout, disposable source folders, test-only credentials, and a staging host. Record the exact commit, OS, PHP version, browser version, date, and PASS / FAIL / BLOCKED / NOT RUN result for each scenario.

## 0. Select the candidate safely

Do not run this runbook against master or merge PR #40 as a substitute for testing. Start from the exact PR #40 head and confirm the commit:

~~~powershell
git fetch origin
git checkout work/v1.0.0-reconciliation-2026-10-27
git pull --ff-only
git rev-parse HEAD
git status --short
~~~

The worktree must be clean. Keep the output of git rev-parse HEAD with the test record. If the branch head changes while testing, rerun CI and manual checks against the new commit.

## 1. Confirm the Windows PHP runtime

Use the same PHP installation for CLI and Apache/XAMPP:

~~~powershell
php -v
php --ini
php -m | Sort-Object
~~~

Required: PHP 8.2 or newer, sodium, and zip. pdo_mysql is optional for the default deployment. Do not rely only on CLI php -m: XAMPP Apache can load a different php.ini. The /health.php response checks the web runtime.

If Sodium or Zip is missing, open the PHP configuration file used by XAMPP Apache, enable the matching extension (for example extension=sodium and extension=zip when those DLLs are supplied by the PHP distribution), save it, and restart Apache. Do not download arbitrary extension DLLs from third-party sites.

## 2. Install and run automated checks locally

From the repository root:

~~~powershell
composer validate --strict --no-check-publish
composer install --no-interaction --prefer-dist --no-progress
composer audit --no-interaction
php bin/self-check.php
php bin/source-audit.php
php bin/security-test.php --full
php tests/CliCredentialExposureTest.php
~~~

Every command must exit with code zero. Do not run composer update during release validation; it changes the resolved dependency graph. A dependency refresh must be performed separately, reviewed, and committed as a Composer-generated lockfile.

For PHP syntax checks:

~~~powershell
Get-ChildItem app,bin,public,tests -Recurse -File -Filter *.php | ForEach-Object {
    php -l $_.FullName
    if ($LASTEXITCODE -ne 0) { throw "PHP syntax check failed: $($_.FullName)" }
}
~~~

For JavaScript syntax checks:

~~~powershell
Get-ChildItem public/client -Recurse -File -Filter *.js | ForEach-Object {
    node --check $_.FullName
    if ($LASTEXITCODE -ne 0) { throw "JavaScript syntax check failed: $($_.FullName)" }
}
~~~

The PHPStan level-7 scan is currently diagnostic, not a clean release gate. It reported 352 existing findings in the first audit attempt. Do not mark it PASS merely because the CI job itself is green when the diagnostic is configured as non-blocking. Track the outstanding findings in Issue #42.

## 3. Configure XAMPP without exposing private files

1. Keep the repository outside the Apache document root.
2. Set Apache's DocumentRoot to the repository's public/ directory, not the repository root.
3. Ensure the matching Apache Directory block permits the intended access and reads the project's .htaccess rules (AllowOverride All when required by the local Apache configuration).
4. Keep storage/, vendor/, config/, .env, .env.example, composer.json, composer.lock, and signing material outside the document root.
5. Give the Apache account only the write permissions it needs for the private storage/ tree. Do not grant broad write access to the project root or public/.

The project bootstrap reads runtime settings with PHP getenv(). A file named .env or .env.example is not automatically loaded by the current bootstrap. Configure these values in the Apache/XAMPP process environment instead.

For an HTTP-only local test, use a local-only Apache configuration such as:

~~~apache
SetEnv SPK_REQUIRE_HTTPS 0
SetEnv SPK_PUBLIC_ORIGIN http://127.0.0.1
~~~

Put those directives in the local test VirtualHost or its relevant Directory block, adjusting host and port to match the URL you actually open. Restart Apache after changing the configuration. Never use SPK_REQUIRE_HTTPS=0 on a public or production deployment.

For production, set SPK_REQUIRE_HTTPS=1, set SPK_PUBLIC_ORIGIN to the exact HTTPS origin, and supply SPK_NAME_PEPPER through the hosting provider's secret/environment facility. Never commit the pepper or put it in a public file. If the pepper is omitted, the application creates a persistent local secret under private storage/secrets/; back up that private storage safely.

## 4. Verify the web runtime and startup

Restart Apache, then open the health endpoint at the exact local origin configured above:

~~~text
http://127.0.0.1/health.php
~~~

Expected:
- HTTP 200.
- JSON field ok is true.
- required.php, required.sodium, required.zip, required.random_bytes, and required.storage are true.
- pdo_mysql may be false when optional MySQL integration is not configured.

Then open the application entry point and verify:
- No PHP warning, notice, fatal error, or stack trace is shown.
- Login/session behavior works.
- Static assets load without 404s.
- Browser console has no unexpected errors.
- The storage tree is created only under private repository storage and cannot be fetched over HTTP.

Restart Apache once more and repeat the health check and a normal page load. Record whether the application remains usable and whether sessions behave as expected.

## 5. Exercise package creation, download, and restore

Use a disposable source folder containing:
- One empty file.
- A small text file.
- A nested directory.
- A filename with non-ASCII characters supported by Windows.
- A binary file generated only for the test (for example, a few MiB of random bytes).
- Several small files to exercise the inventory.

Through the existing UI:
1. Upload the disposable source/archive using the normal workflow.
2. Create a V14 server package with a test-only password and pattern.
3. When a recovery key is offered, copy it once into a temporary offline test note. Do not put it in screenshots, GitHub comments, CI logs, or the test report.
4. Download the encrypted package.
5. Restore once with the password and pattern.
6. Restore a second copy with the independent recovery key.
7. Compare every restored file with its original. Use file hashes, not just filenames.

PowerShell hash comparison example:

~~~powershell
Get-ChildItem .\source-fixture -Recurse -File |
    Get-FileHash -Algorithm SHA256 |
    Select-Object Path, Hash

Get-ChildItem .\restored-fixture -Recurse -File |
    Get-FileHash -Algorithm SHA256 |
    Select-Object Path, Hash
~~~

The file sets and hashes must match. Also verify the empty file, directory tree, and non-ASCII filename are preserved.

Repeat the restore with:
- A wrong password.
- A wrong pattern.
- A deliberately case-modified recovery key.
- A truncated or tampered copy of the test package.
- A destination where a file with the same name already exists.

Expected:
- Invalid credentials or damaged packages fail without returning plaintext.
- A pre-existing destination remains byte-for-byte unchanged.
- No partial restored plaintext or temporary files remain after failure.
- Public error messages do not reveal paths, exception text, package secrets, or recovery keys.

Do not tamper with the only copy of a package. Duplicate the disposable encrypted fixture first.

## 6. Exercise the standalone CLI manually

The command-line tools now accept only paths as positional arguments. Do not use the former syntax with password, pattern, or recovery key after path arguments.

Follow CLI-USAGE.md. In PowerShell, define the hidden-prompt helper from that document, then:
1. Create a disposable package with SPK_PASSWORD and SPK_PATTERN.
2. Confirm the recovery key is shown once and is a case-sensitive 43-character Base64URL string.
3. Restore a copy with password and pattern.
4. Restore another copy using only SPK_RECOVERY_KEY.
5. Try a case-changed recovery key; it must fail.
6. Confirm the old positional-secret syntax is rejected.
7. Confirm shell environment variables are removed in the finally block.

Compare source and restored hashes. Do not paste a real secret into a PowerShell command line, terminal transcript, shell history, screenshot, or GitHub issue. Environment variables reduce command-line/history exposure but are still visible to sufficiently privileged processes running under the same account.

## 7. Check Windows storage failure and cleanup behavior

Do this only in a separate disposable checkout with test data.

1. Create a normal package and retain its encrypted fixture.
2. Confirm normal create, download, and restore operations work.
3. In the disposable checkout only, temporarily remove the Apache account's write access to the test storage directory.
4. Attempt one operation that requires a storage write.
5. Confirm the application reports failure, does not claim success, and does not expose a filesystem path or stack trace.
6. Restore the exact previous ACL.
7. Check whether incomplete uploads, package artifacts, archive staging folders, or partial plaintext restore folders remain.
8. Repeat with a deliberately unwritable restore destination.
9. Restart Apache and ensure private storage remains accessible under the restored ACL.

Do not use icacls /deny against your real project or production storage. If you use ACL commands, export the original ACL first and test on a throwaway folder. Record before/after permissions and remove all test fixtures when done.

## 8. Run real-browser compatibility and accessibility checks

Use actual installed browsers, not only JavaScript syntax checks. Record browser name/version, Windows version, commit, viewport size, and console errors.

At minimum, test the current supported Chromium browser and Firefox; test Safari only on a real supported Apple environment if Safari is part of the support promise.

For the main UI and Browser V13 vault:
- Fresh load, refresh, navigation, and return to the application.
- Package creation/opening with disposable data.
- Wrong credentials and damaged package behavior.
- Narrow viewport (for example 360 px), tablet viewport, and desktop viewport.
- Complete keyboard-only operation with Tab, Shift+Tab, Enter, and Space.
- Visible focus indicator on every interactive control.
- No keyboard trap; dialogs can be opened and dismissed.
- Reduced-motion preference is respected.
- Text, controls, errors, and focus states remain readable at browser zoom 200%.
- No unexpected console errors, unhandled promise rejections, failed network requests, or asset 404s.

Do not claim accessibility conformance from this manual smoke test alone; it is a release QA check, not a certified WCAG audit.

## 9. Measure KDF latency and memory on the real target host

The active V14 profile uses libsodium Argon2id moderate constants. Print the actual values for the tested PHP build:

~~~powershell
php -r "require 'bootstrap.php'; var_export(SecurePackage\Project\V14Descriptor::kdfProfile());"
~~~

Record CPU, physical memory, PHP version, PHP memory_limit, web server model, and hosting-plan limits. Then, on a staging host with disposable packages only:

1. Measure 5–10 normal package creates and restores using a fixed-size fixture.
2. Measure 5–10 failed unlock attempts using a wrong test password/pattern.
3. Record median and slowest observed completion time.
4. Monitor PHP/Apache worker memory during each run.
5. Repeat with two concurrent unlocks, then four only if two are safe.
6. Stop immediately if memory approaches the host limit, the process is killed, or the site becomes unresponsive.

On Windows, monitor with:

~~~powershell
Get-Process php,httpd -ErrorAction SilentlyContinue |
    Select-Object ProcessName, Id, WorkingSet64, PrivateMemorySize64
~~~

On Linux/shared hosting, use the host's supported process/memory monitor (for example, ps, /usr/bin/time -v, or the provider's resource dashboard). Do not run concurrency stress tests against a production site.

Do not lower or increase KDF parameters to make a benchmark look better. Any parameter change alters the security/performance contract and requires a separate compatibility and cryptographic review. The separate SPKG candidate in PR #38 has its own documented KDF profile and must be measured independently if that PR is ever selected.

## 10. Obtain an independent cryptographic/security review

Ask a reviewer who did not author the implementation to inspect the exact candidate commit and its threat model. Give them:
- SECURITY-ENGINEERING.md, SECURITY.md, docs/FORMAT.md, and the security audit documents.
- The active V14 cryptographic, key-derivation, package header, stream, manifest, and restore code.
- The error/cleanup and archive extraction paths.
- The release-signing and external trust-root procedures.

Ask for written findings on key derivation and domain separation, nonce handling, authentication order, parsing/canonicalization, resource bounds, offline guessing, recovery-key handling, temporary-file cleanup, downgrade/format confusion, and release artifact authenticity.

An independent review is not the same as a green CI result. Track findings, fixes, and retest evidence before release approval.

## 11. Sign and verify a release only after approval

Do not sign or publish v1.0.0 while manual tests, compatibility decisions, or independent review are outstanding.

After the release candidate is explicitly approved:
1. Start from the approved, clean release commit.
2. Keep the Ed25519 private key outside the repository and web root. Never send it to ChatGPT, commit it, or place it in an issue.
3. Run all commands in RELEASE-PROCEDURE.md.
4. Verify the release with a public key obtained through an independent channel, not only a public key embedded in the archive.
5. Create the archive and calculate its SHA-256 checksum:

~~~powershell
Get-FileHash .\secure-package-release.zip -Algorithm SHA256
~~~

6. Transfer the archive, checksum, and public trust key. Verify the checksum and signature again after transfer.
7. Publish only the public/ directory as the web root. Keep storage/, configuration, dependency source, logs, and signing material private.

## 12. Record the result

For every scenario, record:
- PASS / FAIL / BLOCKED / NOT RUN.
- Exact commit SHA.
- OS, XAMPP/Apache and PHP versions.
- Browser/version where applicable.
- Date and test operator.
- Sanitized steps and observed result.
- Relevant CI run URL.
- Defect/Issue link for every FAIL or BLOCKED result.

Do not attach passwords, patterns, recovery keys, private signing keys, production package content, plaintext user files, or logs containing sensitive values.

**Release rule:** do not close Issues #6, #7, or #8, merge the reconciliation PR, merge the format-changing PR #38, or publish a v1.0.0 release until the applicable automated and manual evidence is reviewed and accepted.
