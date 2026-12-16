# Secure Package — Complete Project Guide

This guide explains the project from first principles: purpose, components, package formats, data flows, operating model, security boundaries, and routine use. It is the general entry point; implementation and deployment details are linked at the end of each section.

## 1. What this project does

Secure Package is a PHP application and browser compatibility workspace for creating, storing, transferring, and restoring encrypted project packages.

It has two deliberately separate package systems:

1. **V14 server package:** SECURE-PKG-V14, normally transported as a .spkg14 archive. The server receives source files and credentials during creation and restore.
2. **V13 browser package:** SECURE-BROWSER-V13, transported as .spk13. The browser vault uses Web Crypto and a dedicated worker. Its package bytes are separate from V14.

The application also provides account/session handling, resumable uploads, archive inspection, package inventory, access-token downloads, expiry/revocation/deletion, rate limits, audit records, health checks, and release-signing tools.

This is a security-oriented application, not a promise of perfect secrecy or a security certification. A correct cipher does not compensate for unsafe deployment, weak credentials, an untrusted host, or implementation defects.

## 2. Important terms

| Term | Meaning |
| --- | --- |
| Application version | The semantic version in the root VERSION file |
| Package format | The stable compatibility contract used to interpret encrypted package bytes |
| V14 | The current legacy server package format, SECURE-PKG-V14 |
| V13 | The separate browser package format, SECURE-BROWSER-V13 |
| Package root key | A random key generated for a V14 package and wrapped by a credential slot |
| Password and pattern | The two primary user credentials used to derive the V14 credential wrapping key |
| Recovery key | An independent alternate key that can unwrap the same V14 package root key |
| Restore token | A short-lived token that allows retrieval of a completed temporary restore |
| Catalog | Private server-side metadata used to locate and authorize packages |
| External trust root | A public signing key obtained independently from the artifact being verified |

Do not use “version 14” as a synonym for application release 14. The application version and package formats are separate concepts. See [Versioning Policy](../VERSIONING.md).

## 3. System architecture

The project uses a conventional PHP application layout.

~~~text
Repository/
├── app/
│   ├── Api/          HTTP request rules, response handling, controllers
│   ├── Archive/      Archive inspection, limits, extraction and workflow
│   ├── Client/       Browser V13 descriptor and compatibility metadata
│   ├── Crypto/       V14 AEAD, key derivation, streams and Merkle logic
│   ├── Project/      Package builder/reader, archive transport, catalog
│   ├── Security/     Accounts, sessions, tokens, authorization, rate limits
│   └── Storage/      Uploads, jobs, audit log and filesystem helpers
├── bin/              CLI tools, maintenance, self-check and signing
├── config/           Application configuration and optional SQL schema
├── docs/             Technical, contributor, operations and release docs
├── platform/         Optional platform-specific integrations
├── public/            Only directory that should be exposed by the web server
│   ├── api.php        Main V14/server API
│   ├── api-v13.php    Browser V13 encrypted-upload API
│   ├── client/        Browser V13 worker and assets
│   ├── health.php     Main server runtime health
│   └── health-v13.php Browser compatibility runtime health
├── tests/             Regression, integration, adversarial and compatibility tests
├── bootstrap.php      Version validation and SecurePackage autoloading
├── composer.json      PHP/development dependency declaration
├── composer.lock      Exact resolved dependency graph
└── VERSION            Application release version source of truth
~~~

### Application layers

- **HTTP layer:** public/ and app/Api/. It applies request policy, session/CSRF checks, validation, status codes, and generic unexpected-error responses.
- **Archive layer:** app/Archive/. It inspects uploaded archives, enforces nesting and expansion limits, rejects unsafe paths, and extracts only through controlled workflows.
- **Cryptographic layer:** app/Crypto/. It contains V14 key derivation, authenticated encryption, stream encryption, and Merkle calculations.
- **Package layer:** app/Project/. It builds, verifies, archives, catalogs, and restores server packages.
- **Security layer:** app/Security/. It manages accounts, application secrets, authorization, session security, tokens, validation, and rate limits.
- **Storage layer:** app/Storage/. It owns resumable uploads, jobs, atomic files, audit events, and supporting filesystem state.
- **Browser layer:** public/client/ and app/Client/. It implements the separate V13 browser package and encrypted upload boundary.

The application uses a filesystem-backed storage model by default. config/database.sql describes an optional MySQL-related schema; PDO MySQL is not a mandatory runtime dependency for the default workspace.

## 4. Package format compatibility

### 4.1 V14 server package

- Identifier: SECURE-PKG-V14.
- Transport extension: .spkg14.
- The package is directory-backed internally and can be transported as an outer ZIP archive.
- Server creation and restore process plaintext on the PHP host.
- The package header and completion record expose some metadata; filenames and directory relationships are protected by the encrypted manifest.
- The optional Recovery Key is independent from the password/pattern pair.

### 4.2 Browser V13 package

- Identifier: SECURE-BROWSER-V13.
- Extension: .spk13.
- Uses Web Crypto in the browser and a dedicated worker.
- Uses PBKDF2-HMAC-SHA-256 and AES-256-GCM, with authenticated chunk records and integrity verification as defined by the V13 descriptor.
- Its encrypted bytes may be uploaded through the V13 API; that upload is not the same workflow as sending plaintext source files to the server V14 builder.

### 4.3 Do not mix formats

A .spk13 file is not a .spkg14 file. Do not rename extensions, rewrite format fields, attempt fallback parsing, or infer a format from a filename alone.

The stable single-file SPKG candidate is tracked separately in PR #38. It is not the active/default writer on the V14 line described here. The proposed PR #38 policy removes V13/V14 readers and is intentionally breaking for existing packages. It must not be merged without an explicit migration decision and independent review.

See [V14 Format](FORMAT.md), [Migration Notes](MIGRATION.md), and [Stable Package Format](STABLE-PACKAGE-FORMAT.md).

## 5. V14 cryptographic model at a high level

V14 does not use the user's password and pattern directly as the long-term file-encryption key.

1. The builder generates a random 256-bit package root key.
2. Password and pattern are validated and processed with Argon2id through libsodium. Their purpose-separated derived values are combined into a credential wrapping key.
3. The credential wrapping key authenticates and unwraps the package root key from the primary key slot.
4. An optional random Recovery Key can independently wrap the same package root key in a recovery slot.
5. HKDF-SHA-256 derives separate subkeys for manifest encryption, filenames, and file content.
6. Metadata and key slots use XChaCha20-Poly1305 authenticated encryption.
7. Files are encrypted through libsodium secretstream with chunk-bound associated data.
8. Before restore writes plaintext, the reader validates header binding, completion metadata, manifest, file inventory, ciphertext hashes, Merkle root, paths, and destination constraints.

This design does not prevent offline guessing after an attacker obtains a package. A stolen package allows local password/pattern guesses against the wrapped key slot. Use a long, unique password and a separate, non-reused pattern.

### Recovery Key rules

The V14 Recovery Key is a case-sensitive 43-character Base64URL string. Preserve its exact characters. Do not uppercase it, convert it to hexadecimal, or store it beside the encrypted package.

The key is shown once during creation when recovery is enabled. If both primary credentials and the Recovery Key are lost, the project cannot recover the package.

## 6. Server workflow from upload to restore

### 6.1 Account and session

1. The browser requests a CSRF token.
2. Register/login operations use the main API and secure session configuration.
3. Sessions use strict cookie settings and regenerate identifiers at login.
4. Mutating requests are protected by CSRF and same-origin policy.
5. Login and upload admission are rate-limited.

### 6.2 Upload and archive preparation

1. The client declares upload size and may provide a checksum.
2. The server creates an owner-bound resumable upload record.
3. The client sends bounded chunks with offsets.
4. The server validates ownership, offset, quotas, and declared/actual sizes.
5. Upload completion starts a bounded archive workflow.
6. Archive steps inspect untrusted archive contents under configured limits and reject unsafe paths, over-deep nesting, and expansion beyond policy.

### 6.3 Package build

1. The user supplies a valid password and pattern.
2. The builder creates V14 metadata, key slots, encrypted manifest, and encrypted file blobs.
3. Publication is designed to avoid overwriting existing package artifacts.
4. Catalog metadata and access state are persisted.
5. The Recovery Key, if enabled, is returned once and must be stored separately.

### 6.4 Download and access control

The package inventory and access-token endpoints use account/owner context and private catalog metadata. Temporary download tokens are time-limited. Expiry and revocation affect package availability without changing the encrypted package bytes.

### 6.5 Restore

1. The client requests restore with primary credentials or Recovery Key.
2. The server verifies package identity, header binding, completion record, manifest authentication, blob inventory, hashes, Merkle root, and all target paths.
3. Only after preflight does the reader create a new destination.
4. Existing destination paths are rejected; restore must not silently overwrite user data.
5. The completed restore is made available through a short-lived restore token.
6. Failed restore output and owned temporary data are cleaned up; cleanup failures are treated as storage failures rather than silently reported as a successful restore.

See [API Error Contract](API-ERROR-CONTRACT.md) for the documented response and cleanup model.

## 7. Main API surface

The main server API is public/api.php. The supported action names in the current controller are:

| Action | Purpose |
| --- | --- |
| me | Read current authentication state |
| register, login, logout | Account/session lifecycle |
| csrf | Obtain a CSRF token |
| upload-init, upload-chunk, upload-complete | Resumable source upload |
| archive-step | Advance archive inspection/preparation |
| build | Build a V14 package |
| decrypt | Restore a V14 package |
| packages | List the caller's package inventory |
| access-token | Issue a temporary package download token |
| set-expiry, revoke, delete | Package lifecycle controls |
| security-status | Read security diagnostic status |

Mutating requests require request policy, appropriate content type, session/CSRF checks, and relevant owner/authorization checks. The public API returns generic errors for unexpected internal failures.

The separate public/api-v13.php supports V13 browser-upload operations such as descriptor, init, status, chunk, finalize, and delete-upload. It is not a V14 server build API.

Do not treat this summary as a substitute for reading the controller and tests when changing the API contract.

## 8. Storage model and important locations

The active storage roots are configured in config/config.php and default beneath the private repository storage/ directory.

| Storage area | Purpose |
| --- | --- |
| storage/packages/ | Encrypted server package artifacts |
| storage/temp/ | Jobs, temporary restore material, and short-lived tokens |
| storage/uploads/ | Resumable source uploads |
| storage/catalog/ | Private package catalog metadata |
| storage/accounts/ | Filesystem account records |
| storage/audit/ | Audit event records |
| storage/rate-limits/ | Rate-limit state |
| storage/chunks/ | Browser V13 encrypted chunks |
| storage/upload-inventory/ | Browser V13 upload inventory |

The exact names and layout are implementation details and may evolve; use configuration and storage classes rather than hard-coding paths in new code.

**Never expose storage/ over HTTP.** Never commit generated package files, user plaintext, credentials, recovery keys, application secrets, runtime audit logs, or signing keys.

## 9. Runtime requirements and configuration

### Required runtime

- PHP 8.2 or newer.
- PHP Sodium extension.
- PHP Zip extension for archive and portable package workflows.
- A supported filesystem with appropriate private write permissions.
- Modern browser for the browser vault.

PDO MySQL is optional for deployments that enable MySQL-backed integration.

### Environment variables

| Variable | Purpose | Guidance |
| --- | --- | --- |
| SPK_REQUIRE_HTTPS | Require HTTPS for the web application | Use 1 on public/production deployments |
| SPK_PUBLIC_ORIGIN | Exact public origin used for origin validation | Set the exact HTTPS scheme/host in production |
| SPK_NAME_PEPPER | Optional persistent application secret/pepper | Store using the host's secret manager; never commit |

If SPK_NAME_PEPPER is not present, the application can create a persistent local secret under private storage/secrets/. Protect and back up that storage as operationally sensitive state.

The PHP bootstrap reads process environment values using getenv(). A .env file is not automatically loaded by the current bootstrap.

## 10. Limits are security policy

config/config.php contains the operational limits. Current defaults include:
- Up to 3 active source uploads per owner.
- Up to 1 TiB declared upload bytes per owner and per upload.
- 8 MiB resumable upload chunks.
- 100,000 archive entries.
- 16 GiB maximum single archive file.
- 100 GiB total uncompressed archive size.
- Archive depth 8 and up to 64 nested archives.
- 1,000,000 manifest nodes and package entries.
- 1 TiB package size ceiling.
- 2-hour job and upload TTLs.
- 15-minute restore and download-token TTLs.
- 2 MiB maximum JSON request and 64 KiB login body.
- 4 GiB browser package upload ceiling.
- 1,000,000 restored files and 100 GiB total restore bytes.

These are defaults, not a promise that a given host has enough disk, memory, or request timeout capacity to process the maximum values. Apache, PHP-FPM, reverse proxies, shared-hosting quotas, filesystem, and browser limits may impose smaller constraints. Tune the application only after measuring the real host and reviewing security impact.

## 11. Health checks and diagnostics

- public/health.php checks the main PHP workspace runtime, including PHP, Sodium, Zip, and storage readiness.
- public/health-v13.php reports the browser V13 compatibility runtime conditions.
- php bin/self-check.php validates required CLI/runtime capabilities.
- php bin/source-audit.php performs the project source audit.
- php bin/security-test.php --full runs the full regression/security suite.

A healthy HTTP response does not prove that the entire deployment is secure. It does not replace checking the web root, storage permissions, secrets, HTTPS, backups, resource limits, browser behavior, or release integrity.

## 12. Standalone CLI

The active V14 CLI tools accept paths only:

~~~text
php bin/encrypt-directory.php <source-dir> <output-dir>
php bin/decrypt-package.php <package-dir-or-spkg14> <output-dir>
~~~

Passwords and patterns are supplied through short-lived process environment variables; a Recovery Key is supplied through SPK_RECOVERY_KEY. The scripts clear their copies after reading. Environment variables remain visible to sufficiently privileged processes running under the same account, so this is not equivalent to a hardware-backed secret store.

Follow [CLI Usage](CLI-USAGE.md) for hidden prompts on PowerShell and Bash.

## 13. Backup and restore responsibilities

Back up, encrypt, and access-control the private storage/ tree according to the host's threat model. The encrypted package artifact alone may not be sufficient for operational continuity: account/catalog/audit state and the persistent application secret may also matter.

Test backups by restoring to a separate staging location and verifying file hashes. Never test a recovery procedure by overwriting the original data.

Keep Recovery Keys separately from package artifacts. Keep release private keys outside both the repository and web root.

See [Operations and Recovery](OPERATIONS-AND-RECOVERY.md).

## 14. Known limitations and non-goals

- V14 server mode is not server-blind: the host handles plaintext and credentials during creation and restore.
- V13 browser mode is a separate format and code path; its security assumptions differ from V14.
- Offline guessing against a copied package remains possible.
- Encryption does not prove sender identity. Use authenticated transport and independently verified signatures/checksums when origin authenticity matters.
- The project has not claimed a third-party cryptographic certification.
- Automated CI is not a substitute for real XAMPP, shared-hosting, browser accessibility, or independent cryptographic review.
- The stable format proposal in PR #38 is a breaking compatibility decision and is not the current V14 production writer.

## 15. Where to go next

- Install and use the application: [Deployment Guide](DEPLOYMENT.md).
- Work on code: [Development Guide](DEVELOPMENT-GUIDE.md).
- Submit changes: [Contribution Policy](CONTRIBUTION-POLICY.md).
- Operate and back up a deployment: [Operations and Recovery](OPERATIONS-AND-RECOVERY.md).
- Understand the security boundary: [Threat Model](THREAT-MODEL.md).
- Prepare a release: [Release QA Matrix](RELEASE-QA.md) and [Manual Validation Runbook](MANUAL-RELEASE-VALIDATION.md).
