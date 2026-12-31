<div align="center">

# Runiu Antivirus · 儒牛安全

**[简体中文](README.md) · English**

Multi-engine file scanning for fnOS NAS devices. FygoOS compatibility is still under evaluation.

[Releases](https://github.com/pm-parker/runiu-security/releases) · [Requirements](#requirements) · [Installation](#installation) · [Network and privacy](#network-and-privacy)

<img src="docs/screenshots/runiu-fnos-fygoos.png" width="460" alt="Runiu Antivirus with ClamAV, YARA-X and optional Kaspersky protection">

</div>

An infected installer might never run on your NAS, but someone could open it on a computer connected to a share. Runiu checks downloads, shared folders and backups. Monitor new writes and schedule separate scans for files already on disk.

**Start with the default pair, ClamAV and YARA-X.** Both can scan offline with the bundled definitions. Kaspersky protection and CVAP report lookups are separate, optional services. This README describes the source tree; check the release notes for features in a particular package.

## Requirements

- **fnOS:** 1.2.1202 or later on x86_64 (64-bit Intel or AMD). Both protection modes use the same package.
- **FygoOS:** Package compatibility and the minimum OS version have not been verified. Do not assume the fnOS requirements apply.

| Planning estimate | Standard (default) | Enhanced (optional) |
| --- | --- | --- |
| Engines | ClamAV + YARA-X | Standard + Kaspersky local and cloud protection |
| CPU, minimum suggested / recommended | 2 / 4+ cores | 2 / 4+ cores |
| Total NAS RAM, minimum suggested / recommended | 4 / 8+ GB | 8 / 16+ GB |
| Free disk, minimum suggested / recommended | 6 / 10+ GB | 8 / 15+ GB |
| Internet access | Definition and rule updates | Also required for component downloads and cloud queries |
| File analysis | On the NAS | Local analysis plus optional third-party reputation data |

These are planning estimates, not tested minimums. RAM means physical memory, not the application's steady-state usage. Disk estimates exclude user data and quarantined files. Large archives, database reloads and concurrent jobs may need more resources.

On a 4 GB NAS, start with a small folder and standard protection. On an 8 GB NAS running VMs, containers or video transcoding, check available memory during a scan before enabling enhanced protection. Schedule the first full scan outside backup hours.

<details>
<summary>Upstream component requirements</summary>

- [ClamAV recommendations](https://docs.clamav.net/Introduction.html): at least 3 GiB RAM on Linux and 5 GiB free disk space for the application.
- Kaspersky Linux component: Intel Pentium 1 GHz or faster, 1 GB RAM, 1 GB free disk space and internet access.

Component requirements are not additive. Integration does not imply vendor certification of fnOS.

</details>

## Installation

1. Check [GitHub Releases](https://github.com/pm-parker/runiu-security/releases) for a compatible stable build. If available, download its `.fpk` under **Assets** and select **Manual installation** in the fnOS App Center.
2. Grant the app access only to folders you intend to scan, such as Downloads or a public share.
3. Update signatures and rules when online. If offline, use the bundled definitions and update as soon as possible.
4. Scan a small authorized folder. Check that the job finished and review any skipped or unreadable files.
5. Enable monitoring for frequently used folders. Run an initial scan of existing files and schedule follow-up scans.

## Everyday use

| Task | What to do |
| --- | --- |
| Check downloads and synced files | Monitor authorized folders. New and changed files enter the queue after a write. |
| Review stored files | Run a quick, full or targeted scan, or set a schedule. Incremental scans reduce repeated work on unchanged files. |
| Investigate a detection | Review the path, engine and matching rule. Quarantine moves the file out of the share. Restore it only after confirming a false positive. |
| Keep definitions current | Review database and rule versions separately from the application version. |

## Detection engines

| Component | How it works | Default |
| --- | --- | --- |
| ClamAV | Matches known malware signatures. | On |
| YARA-X | Checks file content and structure against rules including YARA-Forge. | On |
| Kaspersky | Adds local scanning and can consult Kaspersky Security Network (KSN) for reputation data. | Off |

Built-in heuristics also flag signs such as deceptive double extensions and auto-start macros. A suspicious pattern alone does not prove infection. Check the file's origin and the detection details before acting.

## Network and privacy

- **Standard scans** analyze files locally without uploading them for scanning. Daily signature and rule updates are enabled by default and contact external sources, including ClamAV and GitHub. Offline scanning does not mean the app never connects to the internet.
- **Kaspersky** requires a separate download. Review and accept the license, privacy policy and KSN statement before enabling it. KSN sends information about scanned objects to Kaspersky as described in that statement. Service availability does not mean every file was queried. Leave it off if you cannot share this information.
- **CVAP** is off by default. A manual lookup requires consent and a personal API key. The request sends the file's SHA-256 in the body and the key in a header over HTTPS to `virus.cverc.org.cn`. It retrieves existing reports without sending file contents, names or paths. A hash can identify a known file. Missing or inconclusive reports do not establish safety.
- **Key storage:** The app stores the CVAP key in plaintext in `settings.json` and records the queried hash in local history. Protect app data and backups. Revoking consent stops lookups but does not erase the key; clear it separately. [CVAP technical notes (Chinese)](docs/CVAP-复核查询.md)
- **Permissions:** The app runs without root privileges. Folder grants and filesystem permissions limit coverage. Quarantine moves files and restore writes them back; verify paths and permissions first.

## Limits

**No detections does not mean every file was fully scanned.** Encrypted archives, insufficient permissions and scan limits can leave gaps. Investigate interruptions and skipped files, then rescan where appropriate.

Monitoring runs after writes. Another device may open a file before scanning finishes. Monitoring cannot prevent an infected client from encrypting a share. Keep endpoint protection, least-privilege access, snapshots and independent backups.

## Screenshots and support

[Screenshots and demos](docs/screenshots/) · [Historical performance notes](docs/2026-12-18-performance-inventory.md) · [Technical documentation](docs/)

- [Release notes](https://github.com/pm-parker/runiu-security/releases): check compatibility and upgrade instructions. Prefer stable builds for important data.
- [Report a problem](https://github.com/pm-parker/runiu-security/issues): include the app and OS versions, enabled engines and steps to reproduce. Remove keys, usernames, private paths and sensitive data before sharing logs.
- [Report a vulnerability](SECURITY.md): follow the security policy rather than posting sensitive details publicly.

## License

Runiu's own source code uses the [MIT License](LICENSE). Third-party components and rules retain their own licenses; see [third-party notices](THIRD-PARTY-NOTICES.md). Kaspersky components are not bundled or covered by this project's MIT license.

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
