# Deployment Guide

## Web root

Expose only the `public/` directory through Apache/XAMPP. Keep the repository root, `storage/`, environment files, dependency manifests, and signing material outside the public web root.

## Environment

```text
SPK_REQUIRE_HTTPS=1
SPK_PUBLIC_ORIGIN=https://your-host.example
SPK_NAME_PEPPER=<long-random-secret>
```

## PHP

Use PHP 8.2+ with Sodium and Zip enabled. Validate the real deployment platform before enabling production traffic.

## Composer

A Composer-generated root composer.lock is part of the reconciliation candidate. For normal setup and release validation, install the locked graph:

~~~bash
composer validate --strict --no-check-publish
composer install --no-interaction --prefer-dist --no-progress
composer audit --no-interaction
~~~

Do **not** run composer update during routine installation or release validation. Use it only when intentionally refreshing dependencies; review package versions, licenses and advisories, rerun the full test suite, and commit the regenerated lockfile.

## Command-line usage

The standalone V14 tools do not accept secrets as command-line arguments. Supply passwords/patterns or a recovery key through temporary process environment variables and clear them after use. Follow [CLI Usage](CLI-USAGE.md) for PowerShell and Bash examples.

## Release signing

Keep the Ed25519 private release key outside the repository. After signing the active source tree, distribute the exact SHA-256 archive checksum and the public trust key through an independent channel.

## Upload quotas

The server enforces both a per-upload size limit and active upload reservations per owner. The current configuration defaults to at most **3 active uploads** and **1 TiB of aggregate declared upload bytes per owner**. Upload initialization is also rate-limited by a hashed remote-address key. Tune `max_active_uploads_per_owner`, `max_active_upload_bytes_per_owner`, `max_upload_bytes`, and the upload TTL in `config/config.php` to fit the actual disk budget and expected workload. These controls complement, but do not replace, filesystem quotas and monitoring.

## Storage permissions

Use restrictive filesystem permissions for package, upload, temporary, catalog, account, rate-limit, and audit directories. Package files should not be executable.

## Recovery key handling

The V14 recovery key is displayed once. Store it offline and separately from the encrypted package. Never place it in issue trackers, source control, server logs, or application telemetry.


## Local secret bootstrap

`SPK_NAME_PEPPER` is recommended for managed production deployments. If it is not set, the application generates a persistent 256-bit local secret at `storage/secrets/name-pepper.bin` with restrictive permissions. Keep the entire `storage/` directory private and backed up with the application data it protects.

The server workspace requires PHP `ext-zip`; `/health.php` reports the deployment as degraded until it is available. `bin/self-check.php` also treats `ext-zip` as a required V14 runtime component.


### Runtime preflight

The main V14 workspace requires PHP `ext-zip` because incoming ZIP archives and portable `.spkg14` releases are processed server-side. The application health endpoint and web UI report this as a required runtime component.
