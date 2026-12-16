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

    echo "CLI credential exposure tests passed.\n";
} finally {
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
