# Operations, Deployment, Backup and Recovery

This guide is for the person who installs, hosts, maintains, backs up, and releases Secure Package. It describes the current filesystem-backed architecture and V14/V13 compatibility boundaries.

## 1. Deployment boundary

The web server must expose only the repository's public/ directory.

Keep these private:
- repository root outside public/,
- storage/,
- config/,
- dependency manifests and vendor/,
- .env and secret files,
- release signing private key,
- backups and audit data.

Do not set the web document root to the repository root. Do not make storage writable by all local users. Give the web-server account only the permissions required to write to the private storage roots.

## 2. Runtime requirements

Required:
- PHP 8.2 or newer,
- Sodium,
- Zip,
- a writable private storage area,
- a supported HTTPS-capable web server for public deployment.

PDO MySQL is optional for the default filesystem-backed workspace.

Check the CLI PHP runtime:

~~~powershell
php -v
php --ini
php -m
~~~

Check the Apache/XAMPP runtime separately using /health.php. Apache may load a different php.ini from the command-line PHP.

## 3. Configuration

The current runtime reads environment variables with getenv().

| Variable | Local development | Production |
| --- | --- | --- |
| SPK_REQUIRE_HTTPS | May be 0 only on a loopback/local test | 1 |
| SPK_PUBLIC_ORIGIN | Exact local origin used in the browser | Exact public HTTPS origin |
| SPK_NAME_PEPPER | Optional test-only value | Long random secret managed outside source control |

The project does not automatically load a .env file in the current bootstrap. Use the operating system, Apache VirtualHost/Directory environment, process manager, or hosting-provider secret facility.

If SPK_NAME_PEPPER is omitted, the application can create a persistent local secret under private storage/secrets/. That file is operationally sensitive. Back it up securely with the relevant private application state. Do not regenerate or delete it casually.

## 4. First startup checklist

1. Deploy a clean, reviewed code tree.
2. Install locked dependencies with composer install.
3. Ensure Sodium and Zip are available to Apache.
4. Configure HTTPS and the exact public origin.
5. Configure the application secret.
6. Create the private storage directory with restrictive permissions.
7. Point the web root to public/.
8. Open /health.php and require ok: true.
9. Open /health-v13.php if the browser V13 compatibility workspace is enabled.
10. Register a test account and complete a disposable package round trip.
11. Inspect Apache/PHP logs for warnings, permission issues, or missing extensions.
12. Confirm direct HTTP requests to private paths are denied.

Do not copy production secrets into a developer's local .env, issue, CI variable, or public log.

## 5. Storage lifecycle

The default configuration places package, upload, catalog, account, audit, rate-limit, chunk, and upload-inventory state under private storage/.

The exact path names are controlled by config/config.php; do not hard-code them into external scripts.

Important lifetimes include:
- jobs: configured job TTL (currently 2 hours by default),
- resumable uploads: configured upload TTL (currently 2 hours),
- restore tokens: configured restore TTL (currently 15 minutes),
- package download tokens: configured token TTL (currently 15 minutes).

The application cleans some temporary state during normal operations; the maintenance script also performs expiration cleanup.

### Cleanup command

~~~bash
php bin/cleanup.php
~~~

This command is destructive to expired temporary entries. Review bin/cleanup.php and the configured TTLs before scheduling it. Run it manually in a disposable copy first, keep a backup, and verify that active uploads/jobs are not removed. Use the host scheduler only after confirming the script's behavior on the deployed filesystem.

### Package compaction

~~~bash
php bin/compact-packages.php --dry-run
~~~

The dry run reports what would be archived/removed. Without --dry-run, the tool archives eligible package directories as .spkg14 and removes the original directory representation; an existing archive with the same package ID may cause the duplicate directory to be removed.

This is a storage migration/maintenance action. Back up the entire package storage tree, inspect the dry-run output, verify archive integrity, and test restore before running without --dry-run on valuable data.

## 6. Backups

A backup plan should consider more than encrypted package archives.

Depending on the deployment, protect:
- storage/packages/,
- storage/catalog/,
- storage/accounts/,
- storage/audit/,
- the persistent application secret under storage/secrets/,
- any other storage state enabled by configuration,
- exact reviewed code version and composer.lock,
- release manifest/signature and externally pinned public key.

Backup requirements:
- Encrypt backup media at rest.
- Restrict access to a minimal operator group.
- Keep an offline or separate-account copy.
- Define retention and deletion periods.
- Test restoration to a separate staging directory.
- Verify hashes and package restore; do not overwrite production during a test.
- Keep Recovery Keys separate from encrypted package backups.

A backup is not proven until a restore test succeeds. A package that cannot be opened because credentials were lost is not recoverable merely because the package file is backed up.

## 7. Incident and recovery procedures

### Suspected credential or Recovery Key exposure

1. Identify which account/package and secret may be affected.
2. Stop sharing the exposed secret and remove public copies where possible.
3. Do not paste the secret into a new issue or incident report.
4. Assess whether the encrypted package itself was copied.
5. Create a new package with fresh credentials if the plaintext source is still available.
6. Revoke/delete old package access using the supported controls where appropriate.
7. Record the incident without including the secret.

Changing a user's account password does not re-encrypt an existing package and does not undo offline guessing against a copied package.

### Suspected server compromise

1. Restrict network access and preserve sanitized logs/evidence.
2. Protect or rotate the hosting account's external secrets and signing credentials from a trusted device.
3. Do not reuse the compromised host to generate new release keys.
4. Restore to a clean host from reviewed source and trusted backups.
5. Verify the release artifact against a separately obtained public trust root.
6. Review whether plaintext, Recovery Keys, accounts, catalog state, or application secrets may have been accessed.
7. Notify affected parties according to applicable law and contractual obligations.

### Failed restore or storage failure

- Do not repeatedly retry against the only copy of the package.
- Keep the original encrypted package unchanged.
- Restore into a new, empty destination.
- Check disk space, filesystem permissions, host quotas and PHP logs.
- Confirm that no partial plaintext destination remains.
- If cleanup failed, preserve the affected private storage path for investigation and restrict access until it is safely handled.

## 8. Resource planning

Application limits do not guarantee that the host can process the maximum allowed workload.

Measure:
- PHP and Apache worker memory,
- KDF latency and concurrent unlock memory,
- temporary disk use during archive extraction and restore,
- maximum upload request size at PHP/proxy/web-server layers,
- process execution timeouts,
- available disk and inode capacity,
- concurrency during failed credential attempts.

The active V14 profile uses libsodium Argon2id moderate constants. The exact numeric values depend on the libsodium build; query the runtime rather than copying numbers from a different host.

Do not run resource stress tests against production. Use a staging host and stop when memory, latency, or worker availability approaches the provider's limit.

## 9. Logging and monitoring

Monitor:
- PHP/Apache errors,
- disk and inode usage,
- repeated authentication failures and rate limits,
- upload failures and quota rejections,
- archive extraction failures,
- package build/restore storage exceptions,
- cleanup failures,
- unexpected 500 responses,
- signature/hash verification failures.

Do not log passwords, patterns, Recovery Keys, private signing keys, plaintext files, full request bodies, or raw exceptions if they may contain sensitive details. The current API boundary intentionally logs exception class metadata rather than exposing the message to clients.

Keep audit logs private and include them in the backup/retention policy.

## 10. Windows/XAMPP specifics

- Point Apache DocumentRoot to public/.
- Ensure the relevant Apache directory configuration reads the project's .htaccess rules where required.
- Ensure Sodium and Zip are enabled in the Apache-loaded PHP configuration.
- Use NTFS ACLs to restrict private storage, and do not give broad write access to the repository root.
- Test create/read/remove and cleanup behavior on a throwaway folder before changing production ACLs.
- Test the application after Apache restart.
- Do not assume Linux permission tests prove Windows ACL correctness.

The optional .spk13 icon integration uses the current Windows user's registry hive and does not set a default open command. Its install/uninstall scripts still require an actual Windows user test to verify Explorer behavior and restoration of the previous icon association. See the Windows File Icon README.

## 11. Release signing and verification

The signing key must be created and stored outside the repository and web root.

Generate a key pair only on a trusted machine:

~~~bash
php bin/generate-release-key.php
~~~

The tool prints the public key to standard output and private key material to standard error. Capture and protect them carefully. Do not redirect both streams to a public log or commit either key.

Sign an approved, clean source tree:

~~~bash
php bin/sign-release.php /secure/location/release-private-key.hex .
~~~

Verify using an independently distributed public key:

~~~powershell
$env:SECURE_PACKAGE_TRUSTED_RELEASE_KEY_HEX = '<64-hex-character-public-key-from-independent-channel>'
php bin/verify-release.php .
Remove-Item Env:SECURE_PACKAGE_TRUSTED_RELEASE_KEY_HEX
~~~

Verification without a pinned external key checks self-consistency against the embedded key only; it does not prove that the artifact came from the maintainer. See Release Procedure.

## 12. Recovery and release checklist

- [ ] Exact code commit and lockfile recorded.
- [ ] Private web root and storage permissions verified.
- [ ] HTTPS and process secrets configured.
- [ ] Health endpoints pass.
- [ ] Backup and restore test recorded.
- [ ] Package build and restore tested with disposable data.
- [ ] Recovery Key stored separately and verified.
- [ ] Expiration/cleanup and quota behavior checked.
- [ ] Resource limits measured on the target host.
- [ ] Real-browser checks recorded.
- [ ] Release signature verified against an external trust root.
- [ ] Manual QA statuses are honest; unrun tests remain NOT RUN.

See Manual Release Validation for detailed operator procedures.
