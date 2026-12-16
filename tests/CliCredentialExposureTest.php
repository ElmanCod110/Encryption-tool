<?php
declare(strict_types=1);

$root = dirname(__DIR__);
$encryptScript = $root . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'encrypt-directory.php';
$decryptScript = $root . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'decrypt-package.php';
$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'spk-cli-credentials-' . bin2hex(random_bytes(8));
$source = $base . DIRECTORY_SEPARATOR . 'source';
$output = $base . DIRECTORY_SEPARATOR . 'packages';
$package = $base . DIRECTORY_SEPARATOR . 'package';
$restore = $base . DIRECTORY_SEPARATOR . 'restore';

if (!mkdir($base, 0700, true)) {
    throw new RuntimeException('Unable to create CLI credential test fixture.');
}

$environmentNames = ['SPK_PASSWORD', 'SPK_PATTERN', 'SPK_RECOVERY_KEY'];
$previousEnvironment = [];
foreach ($environmentNames as $name) {
    $previousEnvironment[$name] = getenv($name);
    putenv($name);
}

$password = 'Strong!Password2026#';
$pattern = 'Az!71_xYp#42Qw9';
$recoveryKey = '';

$run = static function (string $script, array $arguments) use ($root): array {
    $command = array_merge([PHP_BINARY, $script], $arguments);
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $process = proc_open($command, $descriptors, $pipes, $root);
    if (!is_resource($process)) {
        throw new RuntimeException('Unable to start a CLI credential test process.');
    }

    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $exitCode = proc_close($process);

    return [
        'exit_code' => $exitCode,
        'output' => (string) $stdout . (string) $stderr,
    ];
};

try {
    $sentinel = 'CLI_ARG_SECRET_' . bin2hex(random_bytes(8));

    $legacyEncrypt = $run($encryptScript, [$source, $output, $sentinel]);
    if ($legacyEncrypt['exit_code'] === 0 || str_contains($legacyEncrypt['output'], $sentinel)) {
        throw new RuntimeException('The encryption CLI still accepts or exposes a credential argument.');
    }

    $missingEncryptSecrets = $run($encryptScript, [$source, $output]);
    if ($missingEncryptSecrets['exit_code'] !== 1
        || !str_contains($missingEncryptSecrets['output'], 'SPK_PASSWORD')
        || str_contains($missingEncryptSecrets['output'], $sentinel)) {
        throw new RuntimeException('The encryption CLI does not fail clearly when process credentials are missing.');
    }

    $legacyDecrypt = $run($decryptScript, [$package, $restore, $sentinel]);
    if ($legacyDecrypt['exit_code'] === 0 || str_contains($legacyDecrypt['output'], $sentinel)) {
        throw new RuntimeException('The restore CLI still accepts or exposes a credential argument.');
    }

    $missingDecryptSecrets = $run($decryptScript, [$package, $restore]);
    if ($missingDecryptSecrets['exit_code'] !== 1
        || !str_contains($missingDecryptSecrets['output'], 'SPK_PASSWORD')
        || !str_contains($missingDecryptSecrets['output'], 'SPK_RECOVERY_KEY')
        || str_contains($missingDecryptSecrets['output'], $sentinel)) {
        throw new RuntimeException('The restore CLI does not fail clearly when process credentials are missing.');
    }

    if (!mkdir($source, 0700, true)
        || file_put_contents($source . DIRECTORY_SEPARATOR . 'fixture.txt', 'cli-round-trip-fixture') === false) {
        throw new RuntimeException('Unable to create CLI round-trip source fixture.');
    }

    putenv('SPK_PASSWORD=' . $password);
    putenv('SPK_PATTERN=' . $pattern);
    $created = $run($encryptScript, [$source, $output]);
    putenv('SPK_PASSWORD');
    putenv('SPK_PATTERN');

    if ($created['exit_code'] !== 0
        || str_contains($created['output'], $password)
        || str_contains($created['output'], $pattern)
        || !preg_match('/^Package created: (.+)$/m', $created['output'], $packageMatch)
        || !preg_match('/^Recovery key: ([A-Za-z0-9_-]{43})$/m', $created['output'], $recoveryMatch)) {
        throw new RuntimeException('The CLI could not create a package and emit a valid recovery key without exposing credentials.');
    }

    $createdPackage = trim($packageMatch[1]);
    $recoveryKey = $recoveryMatch[1];
    if (!is_dir($createdPackage)) {
        throw new RuntimeException('The CLI reported success but the package directory is missing.');
    }

    putenv('SPK_PASSWORD=' . $password);
    putenv('SPK_PATTERN=' . $pattern);
    $restored = $run($decryptScript, [$createdPackage, $restore]);
    putenv('SPK_PASSWORD');
    putenv('SPK_PATTERN');

    if ($restored['exit_code'] !== 0
        || str_contains($restored['output'], $password)
        || str_contains($restored['output'], $pattern)
        || file_get_contents($restore . DIRECTORY_SEPARATOR . 'fixture.txt') !== 'cli-round-trip-fixture') {
        throw new RuntimeException('The CLI could not restore the package using process credentials.');
    }

    $ambiguousRestore = $base . DIRECTORY_SEPARATOR . 'ambiguous-restore';
    putenv('SPK_PASSWORD=' . $password);
    putenv('SPK_PATTERN=' . $pattern);
    putenv('SPK_RECOVERY_KEY=' . $recoveryKey);
    $ambiguousCredentials = $run($decryptScript, [$createdPackage, $ambiguousRestore]);
    putenv('SPK_PASSWORD');
    putenv('SPK_PATTERN');
    putenv('SPK_RECOVERY_KEY');

    if ($ambiguousCredentials['exit_code'] !== 1
        || !str_contains($ambiguousCredentials['output'], 'Choose either')
        || str_contains($ambiguousCredentials['output'], $recoveryKey)) {
        throw new RuntimeException('The restore CLI did not reject mixed primary and recovery credentials safely.');
    }

    $recoveryRestore = $base . DIRECTORY_SEPARATOR . 'recovery-restore';
    putenv('SPK_RECOVERY_KEY=' . $recoveryKey);
    $recovered = $run($decryptScript, [$createdPackage, $recoveryRestore]);
    putenv('SPK_RECOVERY_KEY');

    if ($recovered['exit_code'] !== 0
        || str_contains($recovered['output'], $recoveryKey)
        || file_get_contents($recoveryRestore . DIRECTORY_SEPARATOR . 'fixture.txt') !== 'cli-round-trip-fixture') {
        throw new RuntimeException('The CLI could not restore the package using its generated base64url recovery key.');
    }

    $wrongRecoveryKey = strtoupper($recoveryKey);
    if ($wrongRecoveryKey === $recoveryKey) {
        $wrongRecoveryKey = strtolower($recoveryKey);
    }
    if ($wrongRecoveryKey === $recoveryKey) {
        throw new RuntimeException('The generated recovery-key fixture has no case-sensitive characters.');
    }

    $wrongRecoveryRestore = $base . DIRECTORY_SEPARATOR . 'wrong-recovery-restore';
    putenv('SPK_RECOVERY_KEY=' . $wrongRecoveryKey);
    $wrongRecovery = $run($decryptScript, [$createdPackage, $wrongRecoveryRestore]);
    putenv('SPK_RECOVERY_KEY');
    if ($wrongRecovery['exit_code'] !== 2 || is_dir($wrongRecoveryRestore)) {
        throw new RuntimeException('The CLI accepted a case-modified recovery key or left a restore destination.');
    }
    sodium_memzero($wrongRecoveryKey);

    echo "CLI credential exposure, password restore, case-sensitive recovery-key rejection, and recovery-key restore tests passed.\n";
} finally {
    putenv('SPK_PASSWORD');
    putenv('SPK_PATTERN');
    putenv('SPK_RECOVERY_KEY');
    sodium_memzero($password);
    sodium_memzero($pattern);
    sodium_memzero($recoveryKey);

    foreach ($environmentNames as $name) {
        $previous = $previousEnvironment[$name];
        if ($previous === false) {
            putenv($name);
        } else {
            putenv($name . '=' . $previous);
        }
    }

    if (is_dir($base)) {
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterator as $item) {
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        @rmdir($base);
    }
}
