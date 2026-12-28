# Incident Summary: PHP2Shell

## Overview

PHP2Shell is the name given to two critical vulnerabilities in PHP itself, CVE-2026-109618 and CVE-2026-109619. Both can allow remote code execution without authentication, and both are rated 9.2 under CVSS v4.0. Because the flaws are in PHP and not in an application, any site running an affected version may be exposed.

PHP released fixes on October 21-22, 2026. Exploitation has been reported in the wild, and CISA added the vulnerabilities to its Known Exploited Vulnerabilities catalog on October 26, 2026.

---

## Vulnerability Summary

| CVE | Advisory | Description |
|---|---|---|
| CVE-2026-109618 | GHSA-w8hw-w9fx-j79w or GHSA-6wmf-4rv5-p3rp | Memory corruption when PHP abandons a request on an out-of-memory error while request memory is only partly initialized |
| CVE-2026-109619 | GHSA-w8hw-w9fx-j79w or GHSA-6wmf-4rv5-p3rp | Error, session, object or extension state survives the end of a request and is reused |

The PHP changelog lists the two advisories and two CVEs together without pairing them.

The public exploit sends file upload requests that use PHP's session upload progress feature. PHP-FPM, Apache mod_php and php-cgi (used by IIS) are all reported as affected.

---

## Affected and Fixed Versions

| Branch | Vulnerable | PHP2Shell fixed in | Follow-up fixes in |
|---|---|---|---|
| 8.5 | Before 8.5.12 | 8.5.12 | 8.5.13 |
| 8.4 | Before 8.4.27 | 8.4.27 | 8.4.28 |
| 8.3 | Before 8.3.36 | 8.3.36 | 8.3.37 |
| 8.2 | Before 8.2.35 | 8.2.35 | 8.2.36 |
| 5.4 to 8.1 | Reported vulnerable | No release | No release |

For 7.4, 8.0 and 8.1, the PHP project published source branches with the fix (for example `PHP-8.1-CVE-2026-109618-109619`), but no releases or Windows builds. A build made from one of these branches is still marked VULNERABLE by the version audit.

**Follow-up fixes:** the November 19, 2026 releases fix further remote code execution bugs, including CVE-2026-115560 and CVE-2026-126714 in session handling. PHP has published more security fixes since then, so install the latest release of your branch.

**Windows rebuilds:** Windows packages with a `-1` suffix, such as 8.5.12-1, are reported to be the same PHP version rebuilt with an updated Brotli library (CVE-2026-111497). The version audit cannot tell them apart from the original builds.

---

## Log and File Indicators of Compromise

| Indicator | Type | Notes |
|---|---|---|
| `php2shell-109618`, `php2shell-109619`, `php2shell-scan`, `php2shell-verify` | User agent | Public exploit and scanners. Easily changed |
| `B7kQpoc618`, `B7kQpoc619` | Multipart boundary | Public exploit. Not in default web logs |
| `JACKALPOC`, `PHP2SHELL_CONFIRMED`, `PHP2SHELL_CHAIN_OK`, `P2S_OK`, `SHL_OK`, `p2s_v2_alive`, `recon0xdeadbeef` | Marker string | In a **response**, these suggest the exploit worked |
| `sess_p2sopchain`, `attacksessionid0001` | Session ID | Used by exploit tooling |
| `Allowed memory size of ... exhausted ... in Unknown on line 0` | PHP error log | Failure before any script started. Can have other causes |
| `wp2s.php`, `php2shell.php`, `autologin_fd.php`, `axiom_*.php`, `tebaran_*.php`, `shell_<8 hex>.php` | Webshell file name | Reported on or attempted against attacked sites |

---

## Network Indicators of Compromise

| Indicator | Type | Notes |
|---|---|---|
| `92.118.112.100` | IP | Loader host |
| `botlesscucks.st` | Domain | Mirai-based botnet reported as Potassium |
| `godofthunder.st` | Domain | Same botnet |
| `gettingheadfromduckysmom.st` | Domain | Same botnet |
| `maste.mangsud.org` | Domain | Same botnet |

Many more scanning addresses have been published. They are left out here because many belong to shared VPNs or research scanners.

---

## Host Behavior

The strongest sign of successful exploitation is PHP or the web server (`php-cgi.exe`, `php.exe`, `httpd.exe`) starting a shell, script host or download tool, such as `cmd.exe`, `powershell.exe` or `certutil.exe`. The IOC scan only sees processes running at that moment. Use EDR or process creation logs (Security event 4688, Sysmon event 1) to look back in time.

---

## Remediation

1. Update PHP to the latest release of a supported branch. Windows Update does not update PHP.
2. Restart IIS application pools, Apache, or any other PHP workers so the new version is loaded.
3. If you cannot update immediately, set `session.upload_progress.enabled = 0` in `php.ini` and restart. This blocks the known upload progress route and CVE-2026-115560, but it is not a complete fix.
4. Run the IOC scan and review logs from mid-October 2026 onward, even on patched hosts.
5. If compromise is suspected, isolate the host, preserve evidence, rebuild from a known good source, and rotate every credential PHP could read.

---

## References

Version and changelog data comes from the PHP source repository. Indicators were collected from the published detection projects and vendor reports below, and have not been independently verified.

- [PHP 8.5 changelog (php-src NEWS)](https://github.com/php/php-src/blob/PHP-8.5/NEWS)
- [PHP news archive 2026](https://www.php.net/archive/2026.php)
- [CISA alert](https://www.cisa.gov/news-events/alerts/2026/10/21/critical-vulnerabilities-php-require-immediate-patching)
- [CERT-EU advisory 2026-018](https://cert.europa.eu/publications/security-advisories/2026-018)
- [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/php2shell-critical-vulnerabilities-in-php/)
- [Sansec](https://sansec.io/research/php2shell)
- [watchTowr FAQ](https://watchtowr.com/intelligence/php-cve-2026-109618-faq/)
- [php2shell-detect](https://github.com/darkfibr/php2shell-detect)
- [JAT Shell Scanner](https://github.com/CyberJean98/JAT-Shell-Scanner)
