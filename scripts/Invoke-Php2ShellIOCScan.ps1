<#
.SYNOPSIS
    Scans a Windows web server for published PHP2Shell (CVE-2026-109618 / CVE-2026-109619) indicators.

.DESCRIPTION
    Checks web and PHP error logs, web root file names, temp / session files, child processes of
    PHP and Apache, and the local DNS cache.

    Findings are labelled:
      SUSPICIOUS - artifact on the host itself. Investigate as a possible compromise.
      ATTEMPT    - exploit or scanner traffic in a log. Not proof of compromise.
      REVIEW     - can have an innocent cause. Look at it in context.

.PARAMETER WebRoot
    One or more web root folders to search. Default: C:\inetpub\wwwroot

.PARAMETER LogPath
    One or more folders holding web server and PHP error logs. Default: C:\inetpub\logs\LogFiles

.PARAMETER TempPath
    One or more PHP temp / session folders. Default: C:\Windows\Temp

.EXAMPLE
    .\Invoke-Php2ShellIOCScan.ps1

.EXAMPLE
    .\Invoke-Php2ShellIOCScan.ps1 -WebRoot 'C:\xampp\htdocs' -LogPath 'C:\xampp\apache\logs','C:\xampp\php\logs' -TempPath 'C:\xampp\tmp'

.NOTES
    Read-only. Does not modify any files or transmit data.
    Run as Administrator for best results.
#>

[CmdletBinding()]
param (
    [string[]]$WebRoot  = @("$env:SystemDrive\inetpub\wwwroot"),
    [string[]]$LogPath  = @("$env:SystemDrive\inetpub\logs\LogFiles"),
    [string[]]$TempPath = @("$env:SystemRoot\Temp")
)

# --- Indicators (sources in docs/incident-summary.md) ---
$c2Domains = @(
    "botlesscucks.st",
    "godofthunder.st",
    "gettingheadfromduckysmom.st",
    "maste.mangsud.org"
)

$logPatterns = @(
    'php2shell-(scan|verify|\d{6})',                       # Scanner and public PoC user agents
    'B7kQpoc\d{3}',                                        # Public PoC multipart boundary
    'JACKALPOC|PHP2SHELL_(CONFIRMED|CHAIN_OK|CORE_)',      # Success markers
    '\b(P2S_OK|SHL_OK)\b|p2s_v2_alive|recon0xdeadbeef',    # Exploit kit markers
    'sess_p2sopchain|attacksessionid0001',                 # Fixed session IDs
    '92\.118\.112\.100'                                    # Loader host
) + ($c2Domains | ForEach-Object { [regex]::Escape($_) })

# Out-of-memory error before any script has started. Normal ones name a script file.
$startupOomPattern = 'Allowed memory size of \d+ bytes exhausted.* in Unknown on line 0'

$webshellPattern = '^(wp2s|php2shell|autologin_fd|axiom_\w*|tebaran_\w*|shell_[0-9a-f]{8})\.php$'
$sessionPattern  = '^sess_(p2sopchain|attacksessionid0001)'

$phpParents    = @("php-cgi.exe", "php.exe", "php-win.exe", "httpd.exe")
$shellChildren = @("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                   "certutil.exe", "bitsadmin.exe", "curl.exe", "rundll32.exe", "whoami.exe")

$counts  = @{ SUSPICIOUS = 0; ATTEMPT = 0; REVIEW = 0 }
$skipped = 0

function Write-Finding {
    param ([string]$Level, [string]$Message)

    $script:counts[$Level]++
    $color = if ($Level -eq "SUSPICIOUS") { "Red" } else { "Yellow" }
    Write-Host "${Level}: $Message" -ForegroundColor $color
}

function Get-FilesToScan {
    param ([string[]]$Path)

    foreach ($folder in $Path) {
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -Recurse -File -Force -ErrorAction SilentlyContinue
        } else {
            $script:skipped++
            Write-Host "NOT CHECKED: $folder does not exist" -ForegroundColor DarkYellow
        }
    }
}

Write-Host "=== PHP2Shell IOC Scan - $env:COMPUTERNAME ===" -ForegroundColor Cyan

# --- 1. Logs ---
Write-Host "`n[1/5] Web and PHP logs" -ForegroundColor Cyan
foreach ($log in (Get-FilesToScan -Path $LogPath)) {
    if ($log.Extension -in ".gz", ".zip", ".7z") {
        $skipped++
        Write-Host "NOT CHECKED: $($log.FullName) is compressed" -ForegroundColor DarkYellow
        continue
    }

    foreach ($check in @(
        @{ Level = "ATTEMPT"; Pattern = $logPatterns;       Text = "PHP2Shell marker" },
        @{ Level = "REVIEW";  Pattern = $startupOomPattern; Text = "request-startup out-of-memory error" }
    )) {
        $hits = @(Select-String -LiteralPath $log.FullName -Pattern $check.Pattern -ErrorAction SilentlyContinue -ErrorVariable readError)
        if ($readError) {
            $skipped++
            Write-Host "NOT CHECKED: $($log.FullName) could not be read" -ForegroundColor DarkYellow
            break
        }
        if ($hits) {
            Write-Finding $check.Level "$($log.FullName) - $($hits.Count) line(s) with $($check.Text)"
            $hits | Select-Object -First 3 | ForEach-Object {
                $line = $_.Line.Trim()
                if ($line.Length -gt 200) { $line = $line.Substring(0, 200) + "..." }
                Write-Host "    [line $($_.LineNumber)] $line"
            }
        }
    }
}

# --- 2. Web root ---
Write-Host "`n[2/5] Web root file names" -ForegroundColor Cyan
Get-FilesToScan -Path $WebRoot | Where-Object { $_.Name -match $webshellPattern } | ForEach-Object {
    Write-Finding "SUSPICIOUS" "$($_.FullName) - named like a reported webshell (modified $($_.LastWriteTime))"
}

# --- 3. Temp and session files ---
Write-Host "`n[3/5] PHP temp and session files" -ForegroundColor Cyan
Get-FilesToScan -Path $TempPath | ForEach-Object {
    if ($_.Name -match $sessionPattern) {
        Write-Finding "SUSPICIOUS" "$($_.FullName) - session ID used by exploit tooling"
    } elseif ($_.Extension -eq ".php") {
        Write-Finding "REVIEW" "$($_.FullName) - PHP file in a temp folder"
    }
}

# --- 4. Processes ---
Write-Host "`n[4/5] Child processes of PHP and Apache" -ForegroundColor Cyan
if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
    $processes = @(Get-CimInstance Win32_Process)
    $parents   = @{}
    $processes | Where-Object { $_.Name -in $phpParents } | ForEach-Object { $parents[$_.ProcessId] = $_.Name }

    $processes | Where-Object { $_.Name -in $shellChildren -and $parents.ContainsKey($_.ParentProcessId) } | ForEach-Object {
        Write-Finding "SUSPICIOUS" "$($parents[$_.ParentProcessId]) started $($_.Name) (PID $($_.ProcessId)): $($_.CommandLine)"
    }
} else {
    $skipped++
    Write-Host "NOT CHECKED: process list is not available on this system" -ForegroundColor DarkYellow
}

# --- 5. DNS cache ---
Write-Host "`n[5/5] DNS cache" -ForegroundColor Cyan
if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
    $dnsCache = @(Get-DnsClientCache -ErrorAction SilentlyContinue)
    foreach ($domain in $c2Domains) {
        if ($dnsCache | Where-Object { $_.Entry -eq $domain -or $_.Entry -like "*.$domain" }) {
            Write-Finding "SUSPICIOUS" "$domain is in the DNS cache - botnet infrastructure"
        }
    }
} else {
    $skipped++
    Write-Host "NOT CHECKED: DNS cache is not available on this system" -ForegroundColor DarkYellow
}

# --- Summary ---
Write-Host "`nSuspicious: $($counts.SUSPICIOUS)  Attempts: $($counts.ATTEMPT)  Review: $($counts.REVIEW)  Not checked: $skipped" -ForegroundColor Cyan
if ($counts.SUSPICIOUS) {
    Write-Host "Treat this host as potentially compromised and follow your IR process." -ForegroundColor Red
} elseif ($counts.ATTEMPT -or $counts.REVIEW) {
    Write-Host "No host artifacts matched, but the log or file findings above need review." -ForegroundColor Yellow
} else {
    Write-Host "No known indicators found in the locations checked. This does not prove the host is clean." -ForegroundColor Green
}
