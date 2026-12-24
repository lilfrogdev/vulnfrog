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
foreach ($UrlValue in @($DownloadUrl, $ChecksumsUrl)) {
    if ($UrlValue -match '[\s\p{Cc}]') { throw 'URL arguments must not contain whitespace or control characters.' }
}

function Assert-SafeUrl([string]$Label, [string]$Url, [bool]$RequireHttps) {
    if ([string]::IsNullOrWhiteSpace($Url)) { throw "$Label must not be empty." }
    if ($Url -match '[\s\p{Cc}]') { throw "$Label must not contain whitespace or control characters." }
    $Parsed = [System.Uri]$null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$Parsed)) {
        throw "$Label is not a valid absolute URL."
    }
    if ([string]::IsNullOrWhiteSpace($Parsed.Host)) { throw "$Label is missing a host." }
    if ($Url -match '^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*@') { throw "$Label is missing a host." }
    if ($RequireHttps) {
        if ($Parsed.Scheme -ne 'https') { throw "$Label must use https://." }
    } elseif ($Parsed.Scheme -notin @('https', 'http')) {
        throw "$Label must use https:// or http://."
    }
    return $Parsed
}

function Invoke-SafeDownload([string]$Uri, [string]$OutFile, [bool]$AllowHttp) {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        Add-Type -AssemblyName System.Net.Http
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    }
    $CurrentUri = [System.Uri]$Uri
    if ($CurrentUri.Scheme -notin @('https', 'http')) { throw "Unsupported download URL scheme: $CurrentUri" }
    if (-not $AllowHttp -and $CurrentUri.Scheme -ne 'https') { throw "Refusing plaintext http download: $CurrentUri" }
    $Handler = [System.Net.Http.HttpClientHandler]::new()
    $Handler.AllowAutoRedirect = $false
    $Client = [System.Net.Http.HttpClient]::new($Handler)
    $Client.Timeout = [TimeSpan]::FromSeconds(120)
    $Cts = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(120))
    try {
        for ($Hop = 0; $Hop -le 10; $Hop++) {
            $Response = $null
            try {
                $Response = $Client.GetAsync($CurrentUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $Cts.Token).GetAwaiter().GetResult()
                $StatusCode = [int]$Response.StatusCode
                if ($StatusCode -in @(301, 302, 303, 307, 308)) {
                    $Location = $Response.Headers.Location
                    if ($null -eq $Location) { throw "Redirect from $CurrentUri is missing a Location header." }
                    if ($Hop -ge 10) { throw "Too many redirects while downloading $Uri." }
                    $NextUri = if ($Location.IsAbsoluteUri) { $Location } else { [System.Uri]::new($CurrentUri, $Location) }
                    if ([string]::IsNullOrWhiteSpace($NextUri.Host)) { throw "Redirect from $CurrentUri is missing a host." }
                    if ($CurrentUri.Scheme -eq 'https' -and $NextUri.Scheme -ne 'https') {
                        throw "Refusing protocol-downgrading redirect from $CurrentUri to $NextUri."
                    }
                    if ($NextUri.Scheme -notin @('https', 'http')) {
                        throw "Refusing redirect to unsupported scheme: $NextUri"
                    }
                    if (-not $AllowHttp -and $NextUri.Scheme -ne 'https') {
                        throw "Refusing plaintext http redirect: $NextUri"
                    }
                    $CurrentUri = $NextUri
                    continue
                }
                if ($StatusCode -lt 200 -or $StatusCode -ge 300) {
                    throw "Download failed for $CurrentUri with HTTP status $StatusCode."
                }
                $ContentStream = $null
                $Stream = $null
                try {
                    $ContentStream = $Response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    $Stream = [System.IO.File]::Create($OutFile)
                    $ContentStream.CopyToAsync($Stream, 81920, $Cts.Token).GetAwaiter().GetResult()
                } finally {
                    if ($null -ne $Stream) { $Stream.Dispose() }
                    if ($null -ne $ContentStream) { $ContentStream.Dispose() }
                }
                return
            } finally {
                if ($null -ne $Response) { $Response.Dispose() }
            }
        }
        throw "Too many redirects while downloading $Uri."
    } finally {
        $Cts.Dispose()
        $Client.Dispose()
        $Handler.Dispose()
    }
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
$ZipAsset = "vulnfrog-windows-$Arch.zip"
$ZipUrl = "$BaseUrl/$ZipAsset"
$ResolvedChecksumsUrl = if ($ChecksumsUrl) { $ChecksumsUrl } else { "$BaseUrl/SHA256SUMS" }
if (-not $Uninstall) {
    if ($ChecksumsUrl) { $null = Assert-SafeUrl '-ChecksumsUrl' $ChecksumsUrl $true }
    if ($DownloadUrl) { $null = Assert-SafeUrl '-DownloadUrl' $DownloadUrl (-not [bool]$Sha256) }
    if (-not $Sha256) { $null = Assert-SafeUrl 'checksums URL' $ResolvedChecksumsUrl $true }
}
$ChecksumSource = if ($Sha256) { "pinned SHA-256 $Sha256" } else { $ResolvedChecksumsUrl }
$Cosign = Get-Command cosign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$CheckSignature = $VerifySignature -or (-not $Sha256 -and $Cosign -and $ResolvedChecksumsUrl.StartsWith("$Releases/", [StringComparison]::OrdinalIgnoreCase))
if ($DryRun) {
    Write-Output "Dry run: install $Version", "Architecture: $Arch", "Asset: $Asset", "Download: $AssetUrl"
    if (-not $Sha256 -and -not $DownloadUrl) {
        Write-Output "Archive: $ZipUrl (preferred when listed in SHA256SUMS)"
    }
    Write-Output "Checksums: $ChecksumSource", "Verify signature: $CheckSignature", "Install path: $Target", "User PATH: $PathAction"
    return
}
if ($CheckSignature -and -not $Cosign) { throw 'Install cosign to use -VerifySignature.' }

$TempDir = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $TempDir | Out-Null
try {
    $TmpBin = Join-Path $TempDir $Asset
    $AllowHttpBinary = [bool]($Sha256 -and ([Uri]$AssetUrl).Scheme -eq 'http')
    if (-not $Sha256 -and -not $DownloadUrl) {
        $ChecksumsPath = Join-Path $TempDir 'SHA256SUMS'
        Invoke-SafeDownload $ResolvedChecksumsUrl $ChecksumsPath $false
        if ($CheckSignature) {
            $BundlePath = "$ChecksumsPath.sigstore.json"
            $BundleUriBuilder = [UriBuilder]::new($ResolvedChecksumsUrl)
            $BundleUriBuilder.Path = "$($BundleUriBuilder.Path).sigstore.json"
            Invoke-SafeDownload $BundleUriBuilder.Uri.AbsoluteUri $BundlePath $false
            & $Cosign.Source verify-blob --bundle $BundlePath `
                --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' `
                --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' $ChecksumsPath
            if ($LASTEXITCODE -ne 0) { throw 'Cosign signature verification failed.' }
        }
        $ZipSha256 = $null
        $RawSha256 = $null
        foreach ($Line in Get-Content -LiteralPath $ChecksumsPath) {
            if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(?:.*[/\\])?([^/\\]+)$') {
                $EntryName = $Matches[2]
                $EntryHash = $Matches[1].ToLowerInvariant()
                if ($EntryName -ceq $ZipAsset) {
                    if ($ZipSha256) { throw "Duplicate checksums for $ZipAsset." }
                    $ZipSha256 = $EntryHash
                } elseif ($EntryName -ceq $Asset) {
                    if ($RawSha256) { throw "Duplicate checksums for $Asset." }
                    $RawSha256 = $EntryHash
                }
            }
        }
        $CanUseZip = $false
        if ($ZipSha256) {
            try {
                Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
                Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
                $CanUseZip = $null -ne [System.IO.Compression.ZipArchiveEntry].GetProperty('ExternalAttributes')
            } catch {
                $CanUseZip = $false
            }
        }
        if ($ZipSha256 -and $CanUseZip) {
            $TmpZip = Join-Path $TempDir $ZipAsset
            Invoke-SafeDownload $ZipUrl $TmpZip $false
            if (-not (Test-Path -LiteralPath $TmpZip -PathType Leaf) -or (Get-Item -LiteralPath $TmpZip).Length -eq 0) {
                throw 'Downloaded archive is missing or empty.'
            }
            $ZipActual = (Get-FileHash -LiteralPath $TmpZip -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($ZipActual -cne $ZipSha256) { throw "SHA-256 mismatch for $ZipAsset." }
            $Archive = [System.IO.Compression.ZipFile]::OpenRead($TmpZip)
            $EntryStream = $null
            $OutStream = $null
            try {
                if ($Archive.Entries.Count -ne 1) { throw "Archive must contain exactly one member: $ZipAsset." }
                $Entry = $Archive.Entries[0]
                if ($Entry.FullName -cne $Asset) { throw "Unexpected archive member: $($Entry.FullName)" }
                if ((($Entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { throw "Refusing symlink archive member: $($Entry.FullName)." }
                if (($Entry.ExternalAttributes -band 0x400) -ne 0) { throw "Refusing reparse point archive member: $($Entry.FullName)." }
                $EntryStream = $Entry.Open()
                $OutStream = [System.IO.File]::Create($TmpBin)
                $EntryStream.CopyTo($OutStream)
            } finally {
                if ($null -ne $OutStream) { $OutStream.Dispose() }
                if ($null -ne $EntryStream) { $EntryStream.Dispose() }
                $Archive.Dispose()
            }
            if (-not (Test-Path -LiteralPath $TmpBin -PathType Leaf) -or (Get-Item -LiteralPath $TmpBin).Length -eq 0) {
                throw 'Extracted binary is missing or empty.'
            }
            if ($RawSha256) {
                $Actual = (Get-FileHash -LiteralPath $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($Actual -cne $RawSha256) { throw "SHA-256 mismatch for $Asset." }
            }
        } else {
            if (-not $RawSha256) { throw "No valid checksum for $Asset." }
            $Sha256 = $RawSha256
            Invoke-SafeDownload $AssetUrl $TmpBin $AllowHttpBinary
            if (-not (Test-Path -LiteralPath $TmpBin -PathType Leaf) -or (Get-Item -LiteralPath $TmpBin).Length -eq 0) {
                throw 'Downloaded binary is missing or empty.'
            }
            $Actual = (Get-FileHash -LiteralPath $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($Actual -cne $Sha256) { throw "SHA-256 mismatch for $Asset." }
        }
    } else {
        Invoke-SafeDownload $AssetUrl $TmpBin $AllowHttpBinary
        if (-not (Test-Path -LiteralPath $TmpBin -PathType Leaf) -or (Get-Item -LiteralPath $TmpBin).Length -eq 0) {
            throw 'Downloaded binary is missing or empty.'
        }
        $Actual = (Get-FileHash -LiteralPath $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
        if (-not $Sha256) {
            $ChecksumsPath = Join-Path $TempDir 'SHA256SUMS'
            Invoke-SafeDownload $ResolvedChecksumsUrl $ChecksumsPath $false
            if ($CheckSignature) {
                $BundlePath = "$ChecksumsPath.sigstore.json"
                $BundleUriBuilder = [UriBuilder]::new($ResolvedChecksumsUrl)
                $BundleUriBuilder.Path = "$($BundleUriBuilder.Path).sigstore.json"
                Invoke-SafeDownload $BundleUriBuilder.Uri.AbsoluteUri $BundlePath $false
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
    }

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
