# Windows IR Triage v4.1.1 Public Beta

This is the first public beta release of Windows IR Triage.

## Positioning

Windows IR Triage is a read-only Windows security triage and persistence evidence collection tool with a separate remediation plan generator. It identifies leads for qualified human review. It is not antivirus software, an EDR replacement, a malware verdict, or proof that a host is clean.

## Supported environments

- Primary validation target: Windows 10 22H2 with Windows PowerShell 5.1
- Compatibility targets: Windows 11 and Windows Server 2016/2019/2022/2025
- Administrator privileges are required for the scanner

## Included

- Process, service, scheduled task, startup, Run/RunOnce, IFEO, Hosts, proxy, network, WMI, BITS, Defender, ADS, RDP, group policy, web root, and local account triage
- Explicit `PASS`, `FINDING`, `INCOMPLETE`, `LIMITED`, and `UNSUPPORTED` check states
- UTF-8 BOM CSV reports
- Evidence collection command generation
- Destructive remediation commands commented by default
- Windows PowerShell 5.1 regression tests and GitHub Actions workflow
- SHA-256 checksums for the canonical ASCII script names

## Safety boundaries

- The scanner writes only to its report directory and does not change security settings.
- The remediation generator writes command files but does not execute them.
- Generated removal, process stop, service change, task removal, firewall, account, registry, and Defender commands require manual review and uncommenting.
- A clean-looking result does not establish that the host is safe.

## Privacy warning

Runtime reports may contain hostnames, usernames, domain names, IP addresses, file paths, hashes, local accounts, and event log data. Never upload raw scan reports, `RemediationEvidence`, malware samples, or customer artifacts to a public GitHub issue.

Use RFC 5737 documentation addresses and synthetic identities in bug reports. See `SECURITY.md` for the disclosure process.

## Known limitations

- Rule-based triage can produce false positives and false negatives.
- Enterprise proxy, Hosts, startup, group policy, security product, and Office configurations require a local baseline.
- ADS and web directory checks use resource limits.
- Security log availability and policy restrictions affect RDP correlation.
- GitHub-hosted CI does not replace validation on a real Windows 10 endpoint.

## Verification

From Windows PowerShell 5.1:

```powershell
.\tests\Invoke-ScannerContractRegression.ps1
.\tests\Invoke-RemediationRegression.ps1 -Root "$env:TEMP\IR_Remediation_Regression"
```

Expected output:

```text
SCANNER CONTRACT: PASS
REGRESSION: PASS
```

Verify canonical script hashes against `SHA256SUMS.txt` before distribution.
