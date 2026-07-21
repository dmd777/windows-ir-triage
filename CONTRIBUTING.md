# Contributing

## Requirements

- Windows PowerShell 5.1
- Windows 10 or Windows Server 2016+
- Synthetic test data only

## Development workflow

1. Create a focused branch.
2. Add or update a regression fixture for behavioral changes.
3. Run both test suites from the repository root:

```powershell
.\tests\Invoke-ScannerContractRegression.ps1
.\tests\Invoke-RemediationRegression.ps1 -Root "$env:TEMP\IR_Remediation_Regression"
```

4. Confirm generated destructive commands remain commented.
5. Confirm no customer report, credential, private address, or malware sample is included.
6. Describe the Windows version and PowerShell version used for manual validation.

## Rules

- Keep the scanner read-only except for report creation.
- Never make query failure look like a successful empty result.
- Do not add broad deletion or cleanup commands.
- Do not whitelist a security product, Office hook, proxy, Hosts entry, or scheduled task by name alone.
- Keep PowerShell 5.1 compatibility unless a major version explicitly changes the support policy.
