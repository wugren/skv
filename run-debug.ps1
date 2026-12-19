# Usage: .\run-debug.ps1 [-Config "path\to\config.yaml"]
# Without -Config, create or reuse config.yaml in the current working directory.
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string] $Config
)

$ErrorActionPreference = 'Stop'

if (-not $PSBoundParameters.ContainsKey('Config')) {
    $Config = Join-Path $PWD.Path 'config.yaml'
    if (-not (Test-Path -LiteralPath $Config)) {
        $bytes = New-Object byte[] 24
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($bytes)
        } finally {
            $rng.Dispose()
        }

        $yaml = @"
port: 8080
environment: 'development'
region: 'local'
account:
  username: 'admin'
  password: '$([Convert]::ToBase64String($bytes))'
login_rate_limit:
  window_seconds: 60
  max_attempts: 5
"@
        # Never overwrite a config created by another invocation.
        $file = [IO.File]::Open($Config, 'CreateNew', 'Write', 'None')
        try {
            $data = [Text.Encoding]::UTF8.GetBytes($yaml)
            $file.Write($data, 0, $data.Length)
        } finally {
            $file.Dispose()
        }
        Write-Host 'Created local config. Find the admin password in the file below.'
    }
}

if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
    throw "Config file not found: $Config"
}
$configPath = (Get-Item -LiteralPath $Config).FullName
$manifest = Join-Path $PSScriptRoot 'src\Cargo.toml'
Write-Host "Config: $configPath"

# Windows PowerShell decodes Cargo's UTF-8 JSON using the console encoding.
& python (Join-Path $PSScriptRoot 'scripts\package.py') --assets-only
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$previousEncoding = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $server = & cargo build --locked --manifest-path $manifest -p skv-server --bin skv-server --message-format=json-render-diagnostics |
        Where-Object { $_ -match '"executable":"' } |
        ConvertFrom-Json |
        Where-Object { $_.target.name -eq 'skv-server' } |
        Select-Object -ExpandProperty executable
} finally {
    [Console]::OutputEncoding = $previousEncoding
}
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
if (-not ($server -is [string])) {
    throw 'Expected one skv-server executable from Cargo.'
}

Write-Host 'Running skv-server (Debug). Press Ctrl+C to stop.'
& $server --config $configPath
exit $LASTEXITCODE
