# Secure Package

**Author:** ElmanCod110

Secure Package is an open-source encrypted project package engine built around explicit cryptographic boundaries, authenticated metadata, fail-closed parsing, bounded resource consumption, and safe restore semantics.

## V14 server package engine

The active server package format is `SECURE-PKG-V14` (`.spkg14`). Its cryptographic format identifier is independent of the application release version. The server format uses:

- Argon2id13 for password and pattern credential derivation through libsodium
- A random 256-bit package root key, wrapped independently from credentials
- XChaCha20-Poly1305 for authenticated metadata and key slots
- `secretstream_xchacha20poly1305` for authenticated file streaming
- HKDF-SHA-256 for explicit key separation
- Header binding authenticated into package operations
- Encrypted filenames and authenticated directory relationships
- SHA-256 ciphertext verification for every package blob
- Merkle-root verification over the complete file inventory before restore
- Fail-closed archive/package/path validation
- No-overwrite restore with preflight conflict detection
- Independent optional recovery-key slot
- Atomic temporary-file writes and secret zeroization where applicable

The server format is designed so that the password and pattern do not directly serve as the long-lived file-encryption key. They derive a wrapping key which unlocks the random package root key; subkeys are then derived for manifests, filenames, and file streams.

## Browser compatibility boundary

The browser-first vault remains `SECURE-BROWSER-V13` (`.spk13`). It is intentionally kept as a separate compatibility boundary rather than silently reinterpreted as the server format.

The browser implementation uses the standards-based Web Crypto API and PBKDF2-HMAC-SHA-256. The server package engine uses Argon2id through libsodium. These are separate designs with separate threat assumptions.

## Repository layout

The repository root contains the active application source and security tooling. Superseded source bundles are intentionally excluded from the working tree; historical release and change explanations remain in Markdown documentation.

## Runtime requirements

- PHP 8.2+
- Sodium extension
- Zip extension for ZIP package workflows
- PDO MySQL is optional for installations that enable MySQL-backed integration
- Modern browser for the separate V13 browser vault

## Local run

Point Apache/XAMPP at the `public/` directory and open the application entry point.

The server package engine is exposed through the main application UI and CLI helpers. The CLI accepts only file paths as arguments; passwords, patterns, and recovery keys must be supplied through short-lived process environment variables.

```text
php bin/encrypt-directory.php <source-dir> <output-dir>
php bin/decrypt-package.php <package-dir-or-spkg14> <output-dir>
```

Follow the [CLI usage guide](docs/CLI-USAGE.md) for hidden prompts on Windows PowerShell and Bash. Do not pass credentials as command-line arguments. A generated package may also expose a one-time recovery key; store it offline and separately from the package.

## Production security baseline

Set:

```text
SPK_REQUIRE_HTTPS=1
SPK_PUBLIC_ORIGIN=https://your-host.example
SPK_NAME_PEPPER=<long-random-server-secret>
```

Keep `storage/`, configuration, environment secrets, and release signing keys outside the public web root. Do not deploy an embedded release public key as the only trust root for high-assurance release verification.

## Documentation

Start with the [documentation index](docs/README.md) or the [complete project guide](docs/PROJECT-GUIDE.md).

Core references:
- [Development Guide](docs/DEVELOPMENT-GUIDE.md)
- [Contribution Policy](docs/CONTRIBUTION-POLICY.md)
- [Operations, Backup and Recovery](docs/OPERATIONS-AND-RECOVERY.md)
- [License and Legal Notes](docs/LEGAL-AND-LICENSE.md)
- [Security Policy](SECURITY.md)
- [Threat Model](docs/THREAT-MODEL.md)
- [V14 Format](docs/FORMAT.md)
- [Migration Notes](docs/MIGRATION.md)
- [API Error Contract](docs/API-ERROR-CONTRACT.md)
- [Release QA Matrix](docs/RELEASE-QA.md)
- [Manual Release Validation](docs/MANUAL-RELEASE-VALIDATION.md)

## Testing and release gates

```bash
php bin/self-check.php
php bin/source-audit.php
php bin/security-test.php --full
find public/client -type f -name '*.js' -print0 | xargs -0 -n1 node --check
composer validate --strict --no-check-publish
composer audit --no-interaction
```

The reconciliation branch now contains a real Composer-generated root `composer.lock`. For a normal checkout, use `composer install --no-interaction --prefer-dist --no-progress`; do not run `composer update` unless you intentionally plan and review a dependency refresh. Check that the lockfile is present in the branch you have checked out.

Before a release, work through the [reproducible release QA matrix](docs/RELEASE-QA.md). It separates CI evidence from manual Windows/XAMPP and real-browser checks; manual scenarios must remain NOT RUN until tested.

For detailed hands-on procedures covering XAMPP, Windows storage failures, CLI credential handling, real-browser checks, target-host KDF measurements, independent review, and release signing, use the [manual release validation runbook](docs/MANUAL-RELEASE-VALIDATION.md).

## Security limitations and exposed metadata

Encryption does not hide every property of a V14 package. The readable package header/completion records expose the format and generation identifiers, random package ID, creation time, cryptographic/KDF profile, whether a recovery slot exists, and integrity-binding values. ZIP entry structure and encrypted blob lengths can reveal the approximate number and sizes of files and the total package size. The encrypted manifest protects filenames and directory relationships; it does not make the entire package indistinguishable from random data of a fixed size.

A copied package can be attacked offline: an attacker can test password-and-pattern guesses against the wrapped key slot without contacting the application. Argon2id raises the cost of each guess but cannot prevent offline guessing. Use a long, unique password and a separate, non-reused pattern. Web rate limits do not protect a package after an attacker obtains a copy. A lost password/pattern or lost recovery key cannot be recovered by the project.

Package encryption also does not prove who sent a package. Use HTTPS, SFTP, or another trusted transfer channel; when sender identity or artifact substitution matters, verify a checksum or signature through an independently trusted channel. Do not rely on a public key embedded only inside the release artifact as the sole trust root.

The version-independent single-file binary format is still a separately reviewed candidate. Until it is approved and integrated, V14 remains the active server writer and browser V13 remains a separate compatibility format. Do not assume that a legacy package has been converted merely because the application version changes.

## Security philosophy

The application treats cryptography, parsing, filesystem handling, authentication, resource limits, and supply-chain integrity as one security boundary. A stronger cipher alone does not make the system secure; every step between untrusted input and plaintext restore must fail closed.


## Project policy and further documentation

- [Versioning policy](VERSIONING.md)
- [Security reporting](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)
- [Support](SUPPORT.md)
- [Deployment guide](docs/DEPLOYMENT.md)
- [Secure CLI usage](docs/CLI-USAGE.md)
- [Format specification](docs/FORMAT.md)
- [Threat model](docs/THREAT-MODEL.md)
- [Migration notes](docs/MIGRATION.md)
- [Release procedure](docs/RELEASE-PROCEDURE.md)
- [Release notes](docs/RELEASE-NOTES.md)
- [Reproducible release QA matrix](docs/RELEASE-QA.md)
- [Validation record](docs/VALIDATION.md)
- [Changelog](CHANGELOG.md)

---

## Like this project?

If Secure Package is useful to you, consider giving it a **star** on GitHub. ⭐ Your support helps more developers discover the project and encourages continued work on secure, reliable encryption tools.

**Found it interesting? [Star the repository](https://github.com/ElmanCod110/Encryption-tool)** — it only takes a second, and it means a lot.
