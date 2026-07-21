[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:TEMP 'IR_Remediation_Regression'),
    [string]$Generator = (Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts\New-WindowsIRRemediation.ps1')
)

$ErrorActionPreference = 'Stop'
$script:Failures = New-Object System.Collections.Generic.List[string]
function Assert-True { param([bool]$Condition, [string]$Message); if (-not $Condition) { $script:Failures.Add($Message) } }
function Read-Text { param([string]$Path); if (-not (Test-Path -LiteralPath $Path)) { return '' }; return [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) }

if (-not (Test-Path -LiteralPath $Generator -PathType Leaf)) { throw "生成器不存在：$Generator" }
New-Item -ItemType Directory -Path $Root -Force | Out-Null
$fixtureJson = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'New-RemediationFixture.ps1') -OutputRoot (Join-Path $Root 'fixtures')
$fixture = $fixtureJson | ConvertFrom-Json

function Test-Case {
    param([string]$Name, [string]$ReportDir)
    $output = Join-Path $Root ('output-' + $Name)
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Generator -ScanReportDir $ReportDir -OutputDir $output | Out-Null
    $instructions = Read-Text (Join-Path $output '客户处置说明.txt')
    $evidence = Read-Text (Join-Path $output '证据采集命令.ps1')
    $remediation = Read-Text (Join-Path $output '确认后处置命令.ps1')
    $casesPath = Join-Path $output '处置对象清单.csv'
    foreach ($generated in @((Join-Path $output '证据采集命令.ps1'), (Join-Path $output '确认后处置命令.ps1'))) {
        try {
            [void][scriptblock]::Create((Read-Text $generated))
            Assert-True $true "$Name 生成脚本无法解析"
        } catch {
            Assert-True $false "$Name 生成脚本无法解析：$($_.Exception.Message)"
        }
    }
    Assert-True (Test-Path -LiteralPath $casesPath) "$Name 缺少处置对象清单.csv"
    Assert-True ($evidence -match '(?m)^# 说明：') "$Name 证据命令缺少中文说明"
    $dangerousLines = @($remediation -split "`r?`n" | Where-Object {
        $_ -notmatch '^\s*#' -and
        $_ -match 'Stop-Process|Remove-Item|sc\.exe\s+(stop|config|delete)|Disable-ScheduledTask|Unregister-ScheduledTask|Set-MpPreference|Remove-MpPreference|Set-ItemProperty|Disable-LocalUser|logoff'
    })
    Assert-True ($dangerousLines.Count -eq 0) "$Name 存在未注释破坏性命令"
    [PSCustomObject]@{ Name=$Name; Output=$output; Instructions=$instructions; Evidence=$evidence; Remediation=$remediation }
}

$full = Test-Case 'full' $fixture.Full
 $reviewBlock = [regex]::Match($full.Remediation, '(?s)# R-\d+ 外部 RDP 连接需要核实.*?(?=\r?\n# ={5,}|\z)').Value
Assert-True (($reviewBlock -match '当前只有 TCP 连接证据') -and ($reviewBlock -notmatch '(?m)^\s*#\s*logoff\s')) 'full RDP Review 错误生成 logoff'
Assert-True ($full.Remediation -match 'logoff <SessionId>') 'full RDP High 缺少 logoff 占位命令'
Assert-True ($full.Remediation -notmatch 'logoff <SessionId> /V') 'RDP 使用了错误的 /V 参数'
$firewallIndex = $full.Remediation.IndexOf('New-NetFirewallRule')
$logoffIndex = $full.Remediation.IndexOf('logoff <SessionId>')
Assert-True ($firewallIndex -ge 0 -and $full.Remediation -match 'New-NetFirewallRule.*198\.51\.100\.69' -and $logoffIndex -gt $firewallIndex) 'RDP High 缺少先封堵再注销流程'
Assert-True (($full.Remediation -match "Remove-MpPreference -ExclusionPath 'C:\\'") -and ($full.Remediation -notmatch 'ExclusionProcess' -and $full.Remediation -notmatch 'ExclusionExtension')) 'Defender 空排除项处理错误'
Assert-True (($full.Instructions -match '需重点核实服务 server power') -and ($full.Evidence -match 'service\.reg')) '服务证据或步骤缺失'
Assert-True (($full.Instructions -match '第1步') -and ($full.Instructions -match '第2步') -and ($full.Instructions -match '第3步')) '对象步骤缺失'
Assert-True (($full.Evidence -match 'R-\d+_service_qc\.txt') -and ($full.Evidence -match 'R-\d+_rdp_events\.txt')) '关键证据未保存到对象专属文件'
Assert-True ($full.Evidence -match 'R-\d+_machine_scripts\.ini\.txt') '组策略 scripts.ini 证据未保存'
Assert-True ($full.Evidence -match '2>&1') '证据命令未捕获错误流'
Assert-True ($full.Evidence -match '&\s*\{.*\}\s*2>&1\s*\|\s*Out-String\s+-Stream\s*\|\s*Out-File') '证据命令未在完整脚本块级捕获错误流'
 $importCsvLines = @($full.Evidence -split "`r?`n" | Where-Object { $_ -match 'Import-Csv' })
 Assert-True (@($importCsvLines | Where-Object { $_ -notmatch 'Out-String\s+-Stream' }).Count -eq 0) 'Import-Csv 证据缺少字符串流转换'
Assert-True ($full.Evidence -match 'startup_items\.csv.*RunWallpaperSetup\.cmd') '启动项证据未按对象筛选'
Assert-True ($full.Evidence -match 'advanced_registry\.csv.*BootShell') '高级注册表证据未按对象筛选'
Assert-True ($full.Remediation -match 'Remove-Item -LiteralPath ''C:\\Users\\Public\\Startup\\RunWallpaperSetup\.cmd'' -Force') '启动项未生成具体路径的默认注释移除命令'
Assert-True ($full.Evidence -match 'R-\d+_startup_(file|hash|copy|path_after)\.txt') '启动项缺少文件级证据或复查证据'
Assert-True (($full.Evidence -notmatch 'Export-ScheduledTask') -or ($full.Evidence -match 'Export-ScheduledTask.*Out-String\s+-Stream\s*\|\s*Out-File')) '计划任务 XML 证据未统一落盘'
Assert-True ($full.Evidence -match 'gpresult\.exe.*Out-File') 'gpresult 证据未保存结果状态'
$policyRegistryBlock = [regex]::Match($full.Remediation, '(?s)# R-\d+ 组策略注册表参数需要核实.*?(?=\r?\n# ={5,}|\z)').Value
Assert-True ($policyRegistryBlock -match '不是脚本文件') '组策略注册表对象缺少类型说明'
Assert-True ($policyRegistryBlock -notmatch '(?m)^# Remove-Item') '组策略注册表对象错误生成文件删除命令'
Assert-True ($full.Evidence -match 'policy_registry\.txt') '组策略注册表对象缺少专属证据'
Assert-True ($full.Evidence -match "Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy") '组策略注册表路径未转换为 PowerShell Provider 格式'
Assert-True ($full.Remediation -match "Disable-ScheduledTask -TaskName 'DuplicateTask' -TaskPath '\\VendorB\\'") '同名计划任务未按 TaskPath 精确匹配'
$ifeoEvidenceLines = @($full.Evidence -split "`r?`n" | Where-Object { $_ -match 'ifeo_risk\.csv.*osppsvc\.exe' })
Assert-True ($ifeoEvidenceLines.Count -eq 2) '同名 IFEO 对象没有分别生成证据命令'
Assert-True (@($ifeoEvidenceLines | Where-Object { $_ -match 'Wow6432Node' }).Count -eq 1) '32 位 IFEO 对象错误匹配到 64 位注册表路径'
Assert-True (@($ifeoEvidenceLines | Where-Object { $_ -notmatch 'Wow6432Node' }).Count -eq 1) '64 位 IFEO 对象错误匹配到 32 位注册表路径'
Assert-True ($full.Evidence -match 'Get-ItemProperty.*Image File Execution Options.*Select-Object Debugger, GlobalFlag, VerifierDlls') 'IFEO 缺少实时注册表值证据'
Assert-True (($full.Evidence -match 'Get-FileHash.*SppExtComObjHook') -and ($full.Evidence -match 'Get-AuthenticodeSignature.*DllPath')) 'IFEO Verifier DLL 缺少哈希或签名证据'

$review = Test-Case 'rdp-review-only' $fixture.ReviewOnly
Assert-True ($review.Remediation -match '不要执行 logoff') 'RDP Review-only 缺少禁止 logoff 说明'
Assert-True ($review.Remediation -notmatch '(?m)^\s*#\s*logoff <SessionId>') 'RDP Review-only 生成了 logoff'

$objectListPath = Join-Path $Root 'object-list\处置对象清单.csv'
New-Item -ItemType Directory -Path (Split-Path -Parent $objectListPath) -Force | Out-Null
$objectListText = @(
    '"CaseId","Risk","EntityType","EntityKey","Title","Reason"'
    '"R-001","High","Process","C:\\sample.exe","高风险进程 sample.exe","C:\\sample.exe; PID=1"'
    '"R-002","High","Defender","DefenderConfiguration","Microsoft Defender 防护配置异常","排除项需要核实"'
) -join [Environment]::NewLine
[IO.File]::WriteAllText($objectListPath, $objectListText + [Environment]::NewLine, (New-Object Text.UTF8Encoding($true)))
$objectOutput = Join-Path $Root 'output-object-list'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Generator -InputMode ObjectList -ObjectListPath $objectListPath -ScanReportDir (Split-Path -Parent $objectListPath) -OutputDir $objectOutput | Out-Null
$objectInstructions = Read-Text (Join-Path $objectOutput '客户处置说明.txt')
$objectRemediation = Read-Text (Join-Path $objectOutput '确认后处置命令.ps1')
Assert-True ($objectInstructions -match '原始扫描明细不完整') 'ObjectList 模式缺少不完整提示'
Assert-True ($objectRemediation -match 'ObjectList 模式没有 Defender 排除项明细') 'ObjectList 模式缺少 Defender 限制提示'
Assert-True ($objectRemediation -notmatch 'Remove-MpPreference -ExclusionPath') 'ObjectList 模式不应生成 Defender 排除项移除命令'

$maliciousListPath = Join-Path $Root 'object-list-malicious\处置对象清单.csv'
New-Item -ItemType Directory -Path (Split-Path -Parent $maliciousListPath) -Force | Out-Null
@([PSCustomObject]@{
    CaseId='R-001'; Risk='Review'; EntityType='Hosts'; EntityKey='HostsFile'
    Title="Hosts 条目需核实`r`nWrite-Output 'TITLE_INJECTED'"
    Reason="测试原因`r`nWrite-Output 'REASON_INJECTED'"
}) | Export-Csv -LiteralPath $maliciousListPath -NoTypeInformation -Encoding UTF8
$maliciousOutput = Join-Path $Root 'output-object-list-malicious'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Generator -InputMode ObjectList -ObjectListPath $maliciousListPath -ScanReportDir (Split-Path -Parent $maliciousListPath) -OutputDir $maliciousOutput | Out-Null
$maliciousEvidence = Read-Text (Join-Path $maliciousOutput '证据采集命令.ps1')
$maliciousRemediation = Read-Text (Join-Path $maliciousOutput '确认后处置命令.ps1')
Assert-True ($maliciousEvidence -notmatch "(?m)^Write-Output '(?:TITLE|REASON)_INJECTED'") '报告字段换行逃逸了证据脚本注释'
Assert-True ($maliciousRemediation -notmatch "(?m)^Write-Output '(?:TITLE|REASON)_INJECTED'") '报告字段换行逃逸了处置脚本注释'

$invalidReport = Join-Path $Root 'invalid-core-report'
New-Item -ItemType Directory -Path $invalidReport -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $invalidReport 'high_risk_findings.csv'), '"Wrong","Columns"' + [Environment]::NewLine, (New-Object Text.UTF8Encoding($true)))
$invalidFailed = $false
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Generator -ScanReportDir $invalidReport -OutputDir (Join-Path $Root 'output-invalid') 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { $invalidFailed = $true }
} catch { $invalidFailed = $true }
Assert-True $invalidFailed '损坏的核心发现 CSV 未被拒绝'

$emptyOutput = Join-Path $Root 'output-empty'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Generator -ScanReportDir $fixture.Empty -OutputDir $emptyOutput | Out-Null
Assert-True (Test-Path -LiteralPath (Join-Path $emptyOutput '客户处置说明.txt')) 'empty 缺少客户说明'
Assert-True (Test-Path -LiteralPath (Join-Path $emptyOutput '确认后处置命令.ps1')) 'empty 缺少确认后处置命令'

if ($script:Failures.Count -gt 0) {
    Write-Host 'REGRESSION: FAIL' -ForegroundColor Red
    $script:Failures | ForEach-Object { Write-Host "- $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'REGRESSION: PASS' -ForegroundColor Green
Write-Host "测试输出：$Root" -ForegroundColor Cyan
