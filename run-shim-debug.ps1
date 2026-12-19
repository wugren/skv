# Usage: .\run-shim-debug.ps1 [-Config "path\to\shim-config.yaml"]
# Without -Config, skv-shim reads its platform default configuration.
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string] $Config
)

$ErrorActionPreference = 'Stop'

$configPath = $null
if ($PSBoundParameters.ContainsKey('Config')) {
    if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
        throw "Config file not found: $Config"
    }
    $configPath = (Get-Item -LiteralPath $Config).FullName
    Write-Host "Config: $configPath"
} else {
    Write-Host 'Config: skv-shim default configuration path'
}
$manifest = Join-Path $PSScriptRoot 'src\Cargo.toml'

# Windows PowerShell decodes Cargo's UTF-8 JSON using the console encoding.
$previousEncoding = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $shim = & cargo build --locked --manifest-path $manifest -p skv-shim --bin skv-shim --message-format=json-render-diagnostics |
        Where-Object { $_ -match '"executable":"' } |
        ConvertFrom-Json |
        Where-Object { $_.target.name -eq 'skv-shim' } |
        Select-Object -ExpandProperty executable
} finally {
    [Console]::OutputEncoding = $previousEncoding
}
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
if (-not ($shim -is [string])) {
    throw 'Expected one skv-shim executable from Cargo.'
}

Write-Host 'Running skv-shim (Debug). Press Ctrl+C to stop.'
if ($null -ne $configPath) {
    & $shim --config $configPath
} else {
    & $shim
}
exit $LASTEXITCODE
