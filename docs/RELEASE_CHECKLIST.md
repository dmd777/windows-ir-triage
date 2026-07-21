# Release Checklist

- [ ] Run all PowerShell parser checks with Windows PowerShell 5.1.
- [ ] Run scanner contract regression.
- [ ] Run remediation regression.
- [ ] Confirm GitHub Actions passes.
- [ ] Validate the scanner on a clean Windows 10 22H2 virtual machine.
- [ ] Review `scan_check_status.csv` for unexplained `INCOMPLETE`, `LIMITED`, or `UNSUPPORTED` states.
- [ ] Confirm no raw customer reports, evidence, credentials, internal addresses, or samples are tracked.
- [ ] Mark the GitHub Release as a pre-release and label it `Public Beta / 公开测试版`.
- [ ] Include the privacy warning and known limitations from `RELEASE_NOTES_v4.1.1-beta.md`.
- [ ] Confirm every destructive generated command is commented.
- [ ] Update `CHANGELOG.md` and version metadata.
- [ ] Generate `SHA256SUMS.txt` from the release scripts.
- [ ] Create a signed or annotated Git tag.
- [ ] Publish known limitations with the GitHub Release.
