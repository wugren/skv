[CmdletBinding()]
param(
    [string]$Version
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = 'wugren/skv-agent'
$releases = "https://github.com/$repo/releases"
$versionPattern = '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z'
$tempDir = $null
$errorMessage = $null

try {
    if ($PSBoundParameters.ContainsKey('Version')) {
        if ([string]::IsNullOrEmpty($Version) -or -not ($Version -match $versionPattern)) {
            throw "invalid version: '$Version' (expected major.minor.patch such as 0.1.0)"
        }
    }

    if ($env:OS -ne 'Windows_NT') {
        throw 'unsupported operating system: this installer supports Windows x64 only'
    }
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    if ($arch -ne 'AMD64') {
        throw "unsupported architecture: $arch (requires x64)"
    }

    $selected = $Version
    if (-not $selected) {
        $response = Invoke-WebRequest -Uri "$releases/latest" -UseBasicParsing -MaximumRedirection 5
        $base = $response.BaseResponse
        $uri = $null
        if ($null -ne $base) {
            $baseNames = @($base.PSObject.Properties | ForEach-Object { $_.Name })
            if (($baseNames -contains 'ResponseUri') -and $base.ResponseUri) {
                $uri = [string]$base.ResponseUri.AbsoluteUri
            } elseif (($baseNames -contains 'RequestMessage') -and $base.RequestMessage) {
                $requestNames = @($base.RequestMessage.PSObject.Properties | ForEach-Object { $_.Name })
                if (($requestNames -contains 'RequestUri') -and $base.RequestMessage.RequestUri) {
                    $uri = [string]$base.RequestMessage.RequestUri.AbsoluteUri
                }
            }
        }
        if (-not $uri) {
            throw 'could not resolve the latest skv-shim release'
        }
        $uri = $uri.TrimEnd('/')
        $tag = ($uri -split '/')[-1]
        if (-not $tag.StartsWith('v')) {
            throw "could not resolve the latest release version from: $uri"
        }
        $candidate = $tag.Substring(1)
        if (-not ($candidate -match $versionPattern)) {
            throw "could not resolve the latest release version from: $uri"
        }
        $selected = $candidate
    }

    $asset = "skv-shim_${selected}_amd64_Setup.exe"
    $url = "$releases/download/v$selected/$asset"
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("skv-shim-install-" + [Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $tempDir -Force)
    $installer = Join-Path $tempDir $asset

    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    Write-Output "Downloading $asset..."
    Invoke-WebRequest -Uri $url -OutFile $installer -UseBasicParsing

    Write-Output "Installing skv-shim $selected (administrator authorization required)..."
    $process = Start-Process -FilePath $installer -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Verb RunAs -Wait -PassThru
    if ($null -eq $process) {
        throw 'skv-shim installer did not start'
    }
    if ($process.ExitCode -ne 0) {
        throw "skv-shim installer failed with exit code $($process.ExitCode)"
    }

    Write-Output ''
    Write-Output "Installed skv-shim $selected."
    Write-Output 'Open a new PowerShell window and run: skv-shim --version'
    Write-Output 'Connect to your server: skv-shim connect --server-url https://skv.example.invalid --auth-key-stdin'
} catch {
    $errorMessage = $_.Exception.Message
} finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($errorMessage) {
    [Console]::Error.WriteLine("skv-shim install: $errorMessage")
    exit 1
}
