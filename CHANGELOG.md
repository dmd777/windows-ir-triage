# Changelog

All notable changes to this project are documented here.

## [4.1.1] - 2026-07-21

Release status: Public Beta / 公开测试版

### Added

- Read-only Windows triage across processes, services, scheduled tasks, startup locations, registry persistence, WMI, BITS, Defender, RDP, local users, web roots, ADS, and group policy evidence.
- Remediation plan generator with evidence commands and destructive commands commented by default.
- UTF-8 BOM CSV reports and explicit check states.
- Scanner contract and remediation regression tests.
- Stable ASCII entry points and Windows PowerShell 5.1 CI workflow.

### Fixed

- PowerShell encoded-task detection no longer treats arbitrary executable `-e` arguments as encoded commands.
- 32-bit and 64-bit IFEO records use exact normalized registry paths.
- IFEO evidence includes live registry values, verifier DLL hashes, and signatures.
- Normal updater entries in `PendingFileRenameOperations` no longer escalate solely because they contain temporary paths.
- Generated evidence captures the entire command block error stream.
- Report-controlled comment text is normalized so embedded newlines cannot escape into executable generated script lines.

### Known limitations

- This is rule-based triage, not a malware verdict or clean-host attestation.
- Several checks are intentionally resource limited.
- Enterprise baselines are required to resolve legitimate proxy, Hosts, startup, group policy, and security-product configurations.
- GitHub-hosted CI does not replace validation on a real Windows 10 endpoint.
