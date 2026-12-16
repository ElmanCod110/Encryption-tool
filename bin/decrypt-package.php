#!/usr/bin/env php
<?php
declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use SecurePackage\Project\PackageArchive;
use SecurePackage\Project\V14PackageReader;
use SecurePackage\Security\Validator;

if ($argc !== 3) {
    fwrite(STDERR, "Usage: php decrypt-package.php <package-dir-or-spkg14> <output-dir>\n");
    fwrite(STDERR, "Set SPK_PASSWORD and SPK_PATTERN, or SPK_RECOVERY_KEY, in the process environment.\n");
    exit(1);
}

[, $package, $output] = $argv;

$password = getenv('SPK_PASSWORD');
$pattern = getenv('SPK_PATTERN');
$recoveryKey = getenv('SPK_RECOVERY_KEY');
$password = is_string($password) ? $password : '';
$pattern = is_string($pattern) ? $pattern : '';
$recoveryKey = is_string($recoveryKey) ? $recoveryKey : '';
putenv('SPK_PASSWORD');
putenv('SPK_PATTERN');
putenv('SPK_RECOVERY_KEY');
if (isset($_ENV) && is_array($_ENV)) {
    unset($_ENV['SPK_PASSWORD'], $_ENV['SPK_PATTERN'], $_ENV['SPK_RECOVERY_KEY']);
}
if (isset($_SERVER) && is_array($_SERVER)) {
    unset($_SERVER['SPK_PASSWORD'], $_SERVER['SPK_PATTERN'], $_SERVER['SPK_RECOVERY_KEY']);
}

if ($recoveryKey !== '' && ($password !== '' || $pattern !== '')) {
    sodium_memzero($password);
    sodium_memzero($pattern);
    sodium_memzero($recoveryKey);
    fwrite(STDERR, "Choose either SPK_RECOVERY_KEY or the SPK_PASSWORD and SPK_PATTERN pair.\n");
    exit(1);
}
if ($recoveryKey === '' && ($password === '' || $pattern === '')) {
    sodium_memzero($password);
    sodium_memzero($pattern);
    sodium_memzero($recoveryKey);
    fwrite(STDERR, "Set SPK_PASSWORD and SPK_PATTERN, or set SPK_RECOVERY_KEY, in the process environment.\n");
    exit(1);
}

$temp = null;
$exitCode = 0;
try {
    if ($recoveryKey !== '') {
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $recoveryKey)) {
            throw new RuntimeException('Invalid recovery key.');
        }
    } else {
        Validator::validatePassword($password);
        Validator::validatePattern($pattern);
    }

    if (is_file($package) && preg_match('/\.spkg14$/i', $package)) {
        $temp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'secure-package-v14-' . bin2hex(random_bytes(12));
        (new PackageArchive())->extract($package, $temp);
        $package = $temp;
    }

    (new V14PackageReader())->restore($package, $output, $password, $pattern, $recoveryKey !== '' ? $recoveryKey : null);
    echo "V14 package restored successfully.\n";
} catch (Throwable) {
    fwrite(STDERR, "Unable to open V14 package.\n");
    $exitCode = 2;
} finally {
    sodium_memzero($password);
    sodium_memzero($pattern);
    sodium_memzero($recoveryKey);
    if ($temp !== null && is_dir($temp)) {
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($temp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($iterator as $item) {
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        @rmdir($temp);
    }
}

exit($exitCode);
