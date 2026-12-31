# Runiu Antivirus — English store listing (draft)

## Short description

Scan NAS downloads and shared folders locally with ClamAV and YARA-X. Schedule checks, monitor new writes and quarantine suspicious files.

## Full description

A file that cannot run on your NAS may still put another computer at risk. Runiu Antivirus checks files where you share them. Grant access to the folders you want to protect, then run a first scan to cover existing files.

- Run quick, full or targeted scans. Schedule recurring checks and skip unchanged files with incremental scanning.
- Queue new and changed files after writes. Check selected files from the file manager for supported file types.
- Review the matching engine and rule before moving a file to quarantine. Restore confirmed false positives.
- Scan offline with bundled definitions. Daily signature and rule downloads are enabled by default.

## Privacy and limitations

Standard scans run locally without uploading files. Two independent options are off by default:

- Kaspersky requires a separate download and acceptance of its terms. KSN shares information about scanned objects with Kaspersky.
- Manual CVAP lookups require consent and a personal API key. HTTPS requests send the SHA-256 and authentication key, not the file, name or path. The app stores the key in plaintext locally and logs the queried hash. Clear the key separately when withdrawing consent.

Monitoring does not block file access. Permissions, encrypted archives and scan limits can prevent inspection. Keep independent backups and endpoint protection.

## Requirements

fnOS 1.2.1202 or later, x86_64. For standard protection, plan for 4 GB of system RAM and 6 GB of free storage or more. These are estimates, not verified minimums. FygoOS compatibility is unverified.

[English guide](../README.en.md)

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
