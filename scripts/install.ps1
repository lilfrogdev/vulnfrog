[CmdletBinding()]
param(
    [string]$Version = 'latest',
    [string]$Dir = '',
    [string]$DownloadUrl = '',
    [string]$ChecksumsUrl = '',
    [string]$Sha256 = '',
    [switch]$VerifySignature,
    [switch]$DryRun,
    [switch]$Uninstall,
    [switch]$NoPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($Value in @($Version, $Dir, $DownloadUrl, $ChecksumsUrl, $Sha256)) {
    if ($Value -match '\p{Cc}') { throw 'Arguments must not contain control characters.' }
}
if ($Version -notmatch '^[vV]?[0-9A-Za-z][0-9A-Za-z._-]*$') { throw 'Invalid -Version.' }
if ($Sha256 -and $Sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw '-Sha256 requires 64 hexadecimal characters.' }
if ($VerifySignature -and $Sha256) { throw 'Cannot combine -VerifySignature with -Sha256.' }
if ([string]::IsNullOrWhiteSpace($Dir)) {
    $LocalAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
    if ([string]::IsNullOrWhiteSpace($LocalAppData)) { throw 'LOCALAPPDATA is unset; pass -Dir explicitly.' }
    $Dir = Join-Path $LocalAppData 'Programs\Vulnfrog\bin'
}
if ($Dir.Contains(';')) { throw 'Invalid installation directory.' }
$Sha256 = $Sha256.ToLowerInvariant()
$Dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dir)
$Target = Join-Path $Dir 'vulnfrog.exe'

function Normalize-PathEntry([string]$Entry) {
    return [Environment]::ExpandEnvironmentVariables($Entry.Trim().Trim('"')).Replace('/', '\').TrimEnd('\')
}

function Update-PathEntries([string]$Current) {
    $Normalized = Normalize-PathEntry $Dir
    $Entries = @($Current -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($Uninstall) {
        return ($Entries | Where-Object { (Normalize-PathEntry $_) -ne $Normalized }) -join ';'
    }
    foreach ($Entry in $Entries) {
        if ((Normalize-PathEntry $Entry) -eq $Normalized) { return ($Entries -join ';') }
    }
    return (@($Entries + $Dir) -join ';')
}

function Update-UserPath {
    if ($NoPath) { return }
    $Current = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Updated = Update-PathEntries $Current
    if ($Updated -cne [string]$Current) {
        [Environment]::SetEnvironmentVariable('Path', $Updated, 'User')
    }
    $env:Path = Update-PathEntries $env:Path
}

$PathAction = if ($NoPath) { 'unchanged' } elseif ($Uninstall) { "remove $Dir" } else { "add $Dir" }
if ($Uninstall) {
    if ($DryRun) {
        Write-Output "Dry run: uninstall $Target", "User PATH: $PathAction"
        return
    }
    foreach ($File in @($Target, "$Target.new.exe", "$Target.old", "$Target.old.exe")) {
        if (Test-Path -LiteralPath $File -PathType Leaf) { Remove-Item -LiteralPath $File -Force }
    }
    Update-UserPath
    Write-Output "Uninstalled vulnfrog from $Dir"
    return
}

$Architecture = $null
if ('System.Runtime.InteropServices.RuntimeInformation' -as [type]) {
    $Architecture = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
}
if (-not $Architecture) { $Architecture = $env:PROCESSOR_ARCHITEW6432 }
if (-not $Architecture) { $Architecture = $env:PROCESSOR_ARCHITECTURE }
$Arch = switch -Regex ([string]$Architecture) {
    '^(AMD64|X64)$' { 'amd64' }
    '^ARM64$' { 'arm64' }
    default { throw "Unsupported Windows architecture: $Architecture" }
}
$Asset = "vulnfrog-windows-$Arch.exe"
$Releases = 'https://github.com/lilfrogdev/vulnfrog/releases'
if ($Version -eq 'latest') {
    $BaseUrl = "$Releases/latest/download"
} else {
    $Ver = $Version -replace '^[vV](?=[0-9A-Za-z])', ''
    $Version = "v$Ver"
    $BaseUrl = "$Releases/download/$Version"
}
$AssetUrl = if ($DownloadUrl) { $DownloadUrl } else { "$BaseUrl/$Asset" }
$ResolvedChecksumsUrl = if ($ChecksumsUrl) { $ChecksumsUrl } else { "$BaseUrl/SHA256SUMS" }
$ChecksumSource = if ($Sha256) { "pinned SHA-256 $Sha256" } else { $ResolvedChecksumsUrl }
$Cosign = Get-Command cosign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$CheckSignature = $VerifySignature -or (-not $Sha256 -and $Cosign -and $ResolvedChecksumsUrl.StartsWith("$Releases/", [StringComparison]::OrdinalIgnoreCase))
if ($DryRun) {
    Write-Output "Dry run: install $Version", "Architecture: $Arch", "Asset: $Asset", "Download: $AssetUrl",
        "Checksums: $ChecksumSource", "Verify signature: $CheckSignature", "Install path: $Target", "User PATH: $PathAction"
    return
}
if ($CheckSignature -and -not $Cosign) { throw 'Install cosign to use -VerifySignature.' }
if ($PSVersionTable.PSVersion.Major -eq 5) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$TempDir = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $TempDir | Out-Null
try {
    $TmpBin = Join-Path $TempDir $Asset
    Invoke-WebRequest -UseBasicParsing -Uri $AssetUrl -OutFile $TmpBin
    if (-not (Test-Path -LiteralPath $TmpBin -PathType Leaf) -or (Get-Item -LiteralPath $TmpBin).Length -eq 0) {
        throw 'Downloaded binary is missing or empty.'
    }
    $Actual = (Get-FileHash -LiteralPath $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $Sha256) {
        $ChecksumsPath = Join-Path $TempDir 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri $ResolvedChecksumsUrl -OutFile $ChecksumsPath
        if ($CheckSignature) {
            $BundlePath = "$ChecksumsPath.sigstore.json"
            $BundleUriBuilder = [UriBuilder]::new($ResolvedChecksumsUrl)
            $BundleUriBuilder.Path = "$($BundleUriBuilder.Path).sigstore.json"
            Invoke-WebRequest -UseBasicParsing -Uri $BundleUriBuilder.Uri.AbsoluteUri -OutFile $BundlePath
            & $Cosign.Source verify-blob --bundle $BundlePath `
                --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' `
                --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' $ChecksumsPath
            if ($LASTEXITCODE -ne 0) { throw 'Cosign signature verification failed.' }
        }
        foreach ($Line in Get-Content -LiteralPath $ChecksumsPath) {
            if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(?:.*[/\\])?([^/\\]+)$' -and $Matches[2] -ceq $Asset) {
                if ($Sha256) { throw "Duplicate checksums for $Asset." }
                $Sha256 = $Matches[1].ToLowerInvariant()
            }
        }
        if (-not $Sha256) { throw "No valid checksum for $Asset." }
    }
    if ($Actual -cne $Sha256) { throw "SHA-256 mismatch for $Asset." }

    if (Test-Path -LiteralPath $Dir -PathType Leaf) { throw "Install directory path is an existing file: $Dir" }
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { New-Item -ItemType Directory -Force -Path $Dir | Out-Null }
    $Stage = "$Target.new.exe"
    $Backup = "$Target.old.exe"
    foreach ($File in @($Target, $Stage, $Backup)) {
        if (Test-Path -LiteralPath $File -PathType Container) { throw "Expected a file, found a directory: $File" }
    }
    try {
        Copy-Item -LiteralPath $TmpBin -Destination $Stage -Force
        if (Test-Path -LiteralPath $Target -PathType Leaf) {
            if (Test-Path -LiteralPath $Backup) { Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue }
            Move-Item -LiteralPath $Target -Destination $Backup -Force
        }
        try {
            Move-Item -LiteralPath $Stage -Destination $Target
        } catch {
            if (Test-Path -LiteralPath $Backup -PathType Leaf) { Move-Item -LiteralPath $Backup -Destination $Target }
            throw
        }
        Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue
    } finally {
        Remove-Item -LiteralPath $Stage -Force -ErrorAction SilentlyContinue
    }
} finally {
    Remove-Item -LiteralPath $TempDir -Recurse -Force
}
Update-UserPath
Write-Output "Installed $Target", 'Run vulnfrog version or vulnfrog setup.'
