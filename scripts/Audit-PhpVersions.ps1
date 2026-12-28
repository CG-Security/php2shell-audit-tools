<#
.SYNOPSIS
    Finds PHP installations on a Windows host and checks them against the PHP2Shell fixed versions.

.DESCRIPTION
    - Looks in PATH, running PHP / Apache processes, common install folders, and any -RootPath given.
    - Reads the version from file metadata. PHP itself is never executed.
    - Classifies each installation as VULNERABLE, OUTDATED, PATCHED or REVIEW.
    - Reports session.upload_progress.enabled from the php.ini beside each installation.

.PARAMETER RootPath
    Optional. One or more extra folders to search recursively.
    Example: D:\Apps

.EXAMPLE
    .\Audit-PhpVersions.ps1

.EXAMPLE
    .\Audit-PhpVersions.ps1 -RootPath 'D:\Apps','E:\Web'

.NOTES
    Read-only. Does not modify any files or transmit data.
    Run as Administrator so that service process paths are visible.
#>

[CmdletBinding()]
param (
    [string[]]$RootPath
)

# PHP2Shell   = first release with the CVE-2026-109618 / CVE-2026-109619 fix (October 2026)
# FollowUp    = first release that also fixes CVE-2026-115560 and other RCE bugs (November 2026)
# Source: NEWS file of each php-src release branch
$fixedVersions = @{
    "8.2" = @{ PHP2Shell = [version]"8.2.35"; FollowUp = [version]"8.2.36" }
    "8.3" = @{ PHP2Shell = [version]"8.3.36"; FollowUp = [version]"8.3.37" }
    "8.4" = @{ PHP2Shell = [version]"8.4.27"; FollowUp = [version]"8.4.28" }
    "8.5" = @{ PHP2Shell = [version]"8.5.12"; FollowUp = [version]"8.5.13" }
}

# The engine DLL is what mod_php and php-cgi actually load, so it is preferred over the .exe
$phpFilePattern = '^(php[578](ts)?\.dll|php-cgi\.exe|php\.exe)$'

function Get-PhpStatus {
    param ([string]$VersionText)

    if ($VersionText -notmatch '^(\d+)\.(\d+)\.(\d+)') {
        return @{ Status = "REVIEW"; Detail = "Version could not be read. Check with: php -v" }
    }

    $version = [version]("{0}.{1}.{2}" -f $Matches[1], $Matches[2], $Matches[3])
    $branch  = "{0}.{1}" -f $version.Major, $version.Minor

    if ($version -lt [version]"5.4.0") {
        return @{ Status = "REVIEW"; Detail = "Predates the affected range, but is long out of support" }
    }
    if ($version -lt [version]"8.2.0") {
        return @{ Status = "VULNERABLE"; Detail = "End-of-life branch with no fixed PHP release. Move to a supported branch" }
    }
    if (-not $fixedVersions.ContainsKey($branch)) {
        return @{ Status = "REVIEW"; Detail = "Branch $branch is not known to this script. Check php.net" }
    }

    $fixed = $fixedVersions[$branch]
    if ($version -lt $fixed.PHP2Shell) {
        return @{ Status = "VULNERABLE"; Detail = "PHP2Shell is fixed in $($fixed.PHP2Shell). Update to the latest $branch release" }
    }
    if ($version -lt $fixed.FollowUp) {
        return @{ Status = "OUTDATED"; Detail = "PHP2Shell fixed, but follow-up RCE fixes need $($fixed.FollowUp) or later" }
    }
    return @{ Status = "PATCHED"; Detail = "Includes the PHP2Shell and November 2026 follow-up fixes" }
}

function Get-UploadProgressSetting {
    param ([string]$Folder)

    $ini = Join-Path $Folder "php.ini"
    if (-not (Test-Path -LiteralPath $ini)) {
        return "No php.ini beside this installation (PHP default is On)"
    }

    $value = $null
    foreach ($line in (Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue)) {
        # The last uncommented value wins, as in PHP
        if ($line -match '^\s*session\.upload_progress\.enabled\s*=\s*"?([^";\s]*)') { $value = $Matches[1] }
    }

    if ($null -eq $value) { return "On (default, not set in php.ini)" }
    if ($value -match '^(0|off|false|no|none|)$') { return "Off" }
    return "On"
}

Write-Host "=== PHP2Shell Version Audit - $env:COMPUTERNAME ===" -ForegroundColor Cyan

# --- Folders known to contain PHP (not searched recursively) ---
$phpFolders = @()
$phpFolders += Get-Command php, php-cgi -CommandType Application -All -ErrorAction SilentlyContinue |
    ForEach-Object { Split-Path $_.Source -Parent }

foreach ($process in (Get-Process -Name php, php-cgi, php-win, httpd -ErrorAction SilentlyContinue)) {
    if ($process.Path) { $phpFolders += Split-Path $process.Path -Parent }

    # Apache loads PHP as a DLL from another folder
    $phpFolders += $process.Modules |
        Where-Object { $_.ModuleName -match $phpFilePattern } |
        ForEach-Object { Split-Path $_.FileName -Parent }
}

# --- Folders searched recursively ---
$searchRoots = @()
if ($env:SystemDrive) {
    $searchRoots += "php", "tools", "xampp", "wamp", "wamp64", "laragon", "inetpub" |
        ForEach-Object { "$env:SystemDrive\$_" }
}
if ($env:ProgramFiles)        { $searchRoots += "$env:ProgramFiles\PHP" }
if (${env:ProgramFiles(x86)}) { $searchRoots += "${env:ProgramFiles(x86)}\PHP" }
$searchRoots = @($searchRoots | Where-Object { Test-Path -LiteralPath $_ })

foreach ($root in $RootPath) {
    if (Test-Path -LiteralPath $root) {
        $searchRoots += $root
    } else {
        Write-Host "WARNING: Root path '$root' does not exist. Skipping." -ForegroundColor Yellow
    }
}

$phpFiles = @()
foreach ($folder in ($phpFolders | Sort-Object -Unique)) {
    $phpFiles += Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $phpFilePattern }
}
foreach ($root in $searchRoots) {
    $phpFiles += Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $phpFilePattern }
}

if (-not $phpFiles) {
    Write-Host "No PHP installations found in the locations searched." -ForegroundColor Green
    Write-Host "If PHP is installed somewhere else, run again with -RootPath."
    exit 0
}

# --- Check each installation ---
$colors  = @{ VULNERABLE = "Red"; OUTDATED = "Yellow"; REVIEW = "Yellow"; PATCHED = "Green" }
$summary = @{ VULNERABLE = 0; OUTDATED = 0; REVIEW = 0; PATCHED = 0 }

foreach ($group in ($phpFiles | Group-Object DirectoryName | Sort-Object Name)) {
    $file = $group.Group | Sort-Object { $_.Extension -ne ".dll" }, Name | Select-Object -First 1

    $result = Get-PhpStatus -VersionText $file.VersionInfo.ProductVersion
    $summary[$result.Status]++

    Write-Host "`n$($result.Status): $($group.Name)" -ForegroundColor $colors[$result.Status]
    Write-Host "    Version:         $($file.VersionInfo.ProductVersion) (from $($file.Name))"
    Write-Host "    Detail:          $($result.Detail)"
    Write-Host "    Upload progress: $(Get-UploadProgressSetting -Folder $group.Name)"
}

Write-Host "`nVulnerable: $($summary.VULNERABLE)  Outdated: $($summary.OUTDATED)  Review: $($summary.REVIEW)  Patched: $($summary.PATCHED)" -ForegroundColor Cyan
Write-Host "Audit complete. A patched version does not rule out earlier compromise; run Invoke-Php2ShellIOCScan.ps1 as well." -ForegroundColor Cyan
