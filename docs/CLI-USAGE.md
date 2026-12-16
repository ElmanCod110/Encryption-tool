# Secure CLI Usage

The V14 command-line tools accept package credentials through short-lived process environment variables. They do **not** accept passwords, patterns, or recovery keys as positional command-line arguments.

This avoids putting credentials directly in the command text, shell history, or ordinary process argument listings. Environment variables are still visible to sufficiently privileged processes running under the same account, so use a trusted local machine and remove the variables immediately after the operation.

## Requirements

- PHP 8.2+
- The Sodium and Zip extensions
- A local working copy of the project

Run commands from the repository root.

## Create a package

The command accepts only the source and output paths:

```text
php bin/encrypt-directory.php <source-dir> <output-dir>
```

It requires both `SPK_PASSWORD` and `SPK_PATTERN`.

### Windows PowerShell

Use hidden prompts rather than typing the secret into a command:

```powershell
function Set-SecretEnvironmentVariable {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Prompt
    )

    $secureValue = Read-Host -Prompt $Prompt -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureValue)
    try {
        $plainValue = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        [Environment]::SetEnvironmentVariable($Name, $plainValue, 'Process')
        Remove-Variable plainValue -ErrorAction SilentlyContinue
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        $secureValue.Dispose()
    }
}

Set-SecretEnvironmentVariable -Name 'SPK_PASSWORD' -Prompt 'Package password'
Set-SecretEnvironmentVariable -Name 'SPK_PATTERN' -Prompt 'Package pattern'

try {
    php .\bin\encrypt-directory.php '.\source-folder' '.\packages'
    $cliExitCode = $LASTEXITCODE
}
finally {
    Remove-Item Env:SPK_PASSWORD, Env:SPK_PATTERN -ErrorAction SilentlyContinue
}

if ($cliExitCode -ne 0) { throw "Package creation failed with exit code $cliExitCode." }
```

The recovery key, when enabled, is printed once after successful creation. Store it offline and separately from the package. Do not paste it into a ticket, log, or source file.

### Bash

```bash
read -r -s -p "Package password: " SPK_PASSWORD
printf '\n'
read -r -s -p "Package pattern: " SPK_PATTERN
printf '\n'
export SPK_PASSWORD SPK_PATTERN

php bin/encrypt-directory.php "./source-folder" "./packages"
status=$?

unset SPK_PASSWORD SPK_PATTERN
exit "$status"
```

## Restore with password and pattern

The command accepts only the package path and destination path:

```text
php bin/decrypt-package.php <package-dir-or-spkg14> <output-dir>
```

Set `SPK_PASSWORD` and `SPK_PATTERN` using the same hidden-prompt procedure above, run the command, and then remove both variables.

## Restore with the independent recovery key

Set only `SPK_RECOVERY_KEY`; do not set it together with the password/pattern pair. The V14 recovery key is a **case-sensitive 43-character Base64URL value**. Preserve its exact case; do not convert it to hexadecimal or uppercase.

### Windows PowerShell

```powershell
Set-SecretEnvironmentVariable -Name 'SPK_RECOVERY_KEY' -Prompt 'Recovery key'

try {
    php .\bin\decrypt-package.php '.\packages\<package-id>' '.\restored'
    $cliExitCode = $LASTEXITCODE
}
finally {
    Remove-Item Env:SPK_RECOVERY_KEY -ErrorAction SilentlyContinue
}

if ($cliExitCode -ne 0) { throw "Package restore failed with exit code $cliExitCode." }
```

### Bash

```bash
read -r -s -p "Recovery key: " SPK_RECOVERY_KEY
printf '\n'
export SPK_RECOVERY_KEY

php bin/decrypt-package.php "./packages/<package-id>" "./restored"
status=$?

unset SPK_RECOVERY_KEY
exit "$status"
```

## Security notes

- Never place a real password, pattern, or recovery key in a command argument.
- Do not use `set SPK_PASSWORD=...` in Command Prompt or inline assignments in a command that may be recorded in shell history.
- Clear process environment variables in a `finally` block or with `unset` immediately after use.
- Do not store recovery keys in the project directory, `storage/`, source control, or application logs.
- The hosted web interface processes plaintext and credentials on the host. This CLI guidance does not change that deployment trust boundary.
- A successful command is not proof of backup quality: verify the restored fixture and keep the original encrypted package until validation is complete.
