# Security Policy

## Supported versions

Security fixes are applied to the latest release only.

## Reporting a vulnerability

Use GitHub Private Vulnerability Reporting when enabled for the repository. Do not open a public issue for vulnerabilities that could expose a host, customer, or unsafe generated command.

Do not upload any of the following to GitHub issues, discussions, or pull requests:

- Raw `IR_Scan_*` directories or `RemediationEvidence`
- Hostnames, usernames, domain names, customer IP addresses, credentials, tokens, or internal paths
- Malware samples or executable attachments
- Unredacted event logs, transcripts, registry exports, or memory artifacts

Provide a minimal synthetic reproducer. Replace addresses with RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and replace host or account names with placeholders.

## Operational safety

The scanner is designed to be read-only except for creating its report directory. The remediation generator writes command files but does not execute them. Generated destructive commands are comments until a qualified operator manually reviews evidence and removes the comment marker.

Scanner CSV files preserve raw evidence and can contain attacker-controlled text. Open unknown reports in a text editor or import columns as text. Do not enable spreadsheet external content, data connections, or formula links.
