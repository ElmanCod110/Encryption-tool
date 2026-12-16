#!/usr/bin/env php
<?php
declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use SecurePackage\Project\V14PackageBuilder;
use SecurePackage\Project\PackageId;
use SecurePackage\Security\Validator;

if ($argc !== 3) {
    fwrite(STDERR, "Usage: php encrypt-directory.php <source-dir> <output-dir>\n");
    fwrite(STDERR, "Set SPK_PASSWORD and SPK_PATTERN in the process environment; do not pass secrets as arguments.\n");
    exit(1);
}

[, $source, $output] = $argv;

$password = getenv('SPK_PASSWORD');
$pattern = getenv('SPK_PATTERN');
$password = is_string($password) ? $password : '';
$pattern = is_string($pattern) ? $pattern : '';
putenv('SPK_PASSWORD');
putenv('SPK_PATTERN');
if (isset($_ENV) && is_array($_ENV)) {
    unset($_ENV['SPK_PASSWORD'], $_ENV['SPK_PATTERN']);
}
if (isset($_SERVER) && is_array($_SERVER)) {
    unset($_SERVER['SPK_PASSWORD'], $_SERVER['SPK_PATTERN']);
}

if ($password === '' || $pattern === '') {
    sodium_memzero($password);
    sodium_memzero($pattern);
    fwrite(STDERR, "SPK_PASSWORD and SPK_PATTERN are required in the process environment.\n");
    exit(1);
}

$exitCode = 0;
try {
    Validator::validatePassword($password);
    Validator::validatePattern($pattern);
    if (!is_dir($source)) {
        throw new RuntimeException('Source directory does not exist.');
    }

    $packageId = PackageId::generate();
    $packageDir = rtrim($output, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $packageId;
    if (!mkdir($packageDir, 0700, true)) {
        throw new RuntimeException('Unable to create the package output directory.');
    }

    $result = (new V14PackageBuilder())->build($source, $packageDir, $password, $pattern, $packageId, true);
    echo "Package created: {$packageDir}\n";
    echo "Format: {$result['format']}\n";
    if ($result['recovery_key'] !== null) {
        echo "Recovery key: {$result['recovery_key']}\n";
        sodium_memzero($result['recovery_key']);
    }
} catch (Throwable) {
    fwrite(STDERR, "Unable to create package.\n");
    $exitCode = 2;
} finally {
    sodium_memzero($password);
    sodium_memzero($pattern);
}

exit($exitCode);
