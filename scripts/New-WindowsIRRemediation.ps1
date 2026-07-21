<#
.SYNOPSIS
    根据 Windows 初筛报告生成中文处置流程和命令。
.DESCRIPTION
    本脚本只读取扫描报告并生成说明文件、证据命令和处置命令。
    本脚本不会执行任何生成的命令，不会修改目标主机。
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$ScanReportDir,

    [string]$OutputDir = '',

    [ValidateSet('ScanReport', 'ObjectList')]
    [string]$InputMode = 'ScanReport',

    [string]$ObjectListPath = ''
)

$ErrorActionPreference = 'Stop'
$ScanReportDir = $ScanReportDir.Trim()
if ($InputMode -eq 'ObjectList' -and -not [string]::IsNullOrWhiteSpace($ObjectListPath)) {
    $ObjectListPath = $ObjectListPath.Trim()
} elseif ($InputMode -eq 'ObjectList') {
    $ObjectListPath = Join-Path $ScanReportDir '处置对象清单.csv'
}
if (-not (Test-Path -LiteralPath $ScanReportDir -PathType Container)) {
    throw "扫描报告目录不存在：$ScanReportDir。请确认路径正确，并删除路径首尾多余空格。"
}
$FindingsPath = Join-Path $ScanReportDir 'high_risk_findings.csv'
if ($InputMode -eq 'ScanReport' -and -not (Test-Path -LiteralPath $FindingsPath -PathType Leaf)) {
    $OutputMarker = Join-Path $ScanReportDir '处置对象清单.csv'
    if (Test-Path -LiteralPath $OutputMarker -PathType Leaf) {
        throw "输入目录是处置输出目录，不是原始扫描报告目录：$ScanReportDir。请将 -ScanReportDir 指向包含 high_risk_findings.csv 的 C:\temp\IR_Scan_xxx 目录。"
    }
    throw "扫描报告缺少 high_risk_findings.csv：$ScanReportDir。为避免误生成空结果，脚本已停止。"
}
if ($InputMode -eq 'ObjectList' -and -not (Test-Path -LiteralPath $ObjectListPath -PathType Leaf)) {
    throw "ObjectList 模式找不到处置对象清单：$ObjectListPath"
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputBase = if ($InputMode -eq 'ObjectList') { Split-Path -Parent $ObjectListPath } else { $ScanReportDir }
    $OutputDir = Join-Path $OutputBase 'Remediation'
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

function Add-Line {
    param([System.Collections.Generic.List[string]]$Lines, [string]$Text = '')
    if ($Text.TrimStart().StartsWith('#')) {
        $Text = $Text -replace '[\r\n]+', ' '
    }
    $Lines.Add($Text)
}

function Add-ExplainedCommand {
    param(
        [System.Collections.Generic.List[string]]$Lines,
        [string]$Explanation,
        [string]$Command,
        [switch]$Commented
    )
    Add-Line $Lines "# 说明：$Explanation"
    Add-Line $Lines $(if ($Commented) { "# $Command" } else { $Command })
}

function Add-EvidenceCommand {
    param(
        [System.Collections.Generic.List[string]]$Lines,
        [string]$Explanation,
        [string]$Command,
        [string]$FileName
    )
    Add-Line $Lines "# 说明：$Explanation 结果保存到 `$EvidenceDir\$FileName。"
    Add-Line $Lines "& { $Command } 2>&1 | Out-String -Stream | Out-File (Join-Path `$EvidenceDir $(Quote-PsString $FileName)) -Encoding UTF8"
}

function Add-EvidenceCopyCommand {
    param(
        [System.Collections.Generic.List[string]]$Lines,
        [string]$Explanation,
        [string]$Command,
        [string]$FileName
    )
    Add-Line $Lines "# 说明：$Explanation 结果保存到 `$EvidenceDir\$FileName。"
    Add-Line $Lines "& { $Command } 2>&1 | Out-String -Stream | Out-File (Join-Path `$EvidenceDir $(Quote-PsString $FileName)) -Encoding UTF8"
}

$ReportWarnings = New-Object System.Collections.Generic.List[string]
function Get-ReportRows {
    param([string]$Name)
    $path = Join-Path $ScanReportDir $Name
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try { return @(Import-Csv -LiteralPath $path -ErrorAction Stop) }
        catch {
            $script:ReportWarnings.Add("可选报告 $Name 解析失败：$($_.Exception.Message)")
            return @()
        }
    }
    return @()
}

function Convert-ToRegistryProviderPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $Path = $Path -replace '^(?i)Microsoft\.PowerShell\.Core\\Registry::', 'Registry::'
    if ($Path -match '^(?i)(?:Registry::)?HKEY_LOCAL_MACHINE\\(.+)$') { return 'HKLM:\' + $matches[1] }
    if ($Path -match '^(?i)(?:Registry::)?HKEY_CURRENT_USER\\(.+)$') { return 'HKCU:\' + $matches[1] }
    if ($Path -match '^(?i)(?:Registry::)?HKEY_USERS\\(.+)$') { return 'Registry::HKEY_USERS\' + $matches[1] }
    return $Path
}

function Quote-PsString {
    param([string]$Value)
    if ($null -eq $Value) { return "''" }
    return "'" + $Value.Replace("'", "''") + "'"
}

function Get-UniqueCaseId {
    param([string]$Prefix, [int]$Number)
    return ('{0}-{1:000}' -f $Prefix, $Number)
}

$Findings = if ($InputMode -eq 'ObjectList') {
    @(Import-Csv -LiteralPath $ObjectListPath -ErrorAction Stop | Where-Object { $_.Risk -in @('High', 'Review') } | ForEach-Object {
        [PSCustomObject]@{
            Hostname = ''; ScanId = ''; Risk = $_.Risk; Category = $_.EntityType
            Title = $_.Title; Detail = $_.Reason
        }
    })
} elseif (Test-Path -LiteralPath $FindingsPath -PathType Leaf) {
    $headerLine = Get-Content -LiteralPath $FindingsPath -TotalCount 1 -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($headerLine)) { throw 'high_risk_findings.csv 为空或缺少表头。' }
    $headerProbe = @(@($headerLine, '"","","","",""') | ConvertFrom-Csv -ErrorAction Stop) | Select-Object -First 1
    $requiredColumns = @('Risk','Category','Title','Detail')
    $missingColumns = @($requiredColumns | Where-Object { $_ -notin $headerProbe.PSObject.Properties.Name })
    if ($missingColumns.Count -gt 0) { throw "high_risk_findings.csv 缺少必要字段：$($missingColumns -join ', ')" }
    $findingRows = @(Import-Csv -LiteralPath $FindingsPath -ErrorAction Stop)
    @($findingRows | Where-Object { $_.Risk -in @('High', 'Review') })
} else {
    @()
}
$ProcessRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'process_risk.csv' } else { @() }
$ServiceRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'service_risk.csv' } else { @() }
$TaskRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'scheduled_task_risk.csv' } else { @() }
$NetworkRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'network_connections.csv' } else { @() }
$PolicyRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'group_policy_scripts.csv' } else { @() }
$PolicyRegistryRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'group_policy_script_registry.csv' } else { @() }
$DefenderExclusionRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'defender_exclusions.csv' } else { @() }
$UserRiskRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'user_risk.csv' } else { @() }
$StartupRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'startup_items.csv' } else { @() }
$RunRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'registry_run_risk.csv' } else { @() }
$IfeoRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'ifeo_risk.csv' } else { @() }
$WmiRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'wmi_bindings.csv' } else { @() }
$WebRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'web_script_inventory.csv' } else { @() }
$AdsRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'alternate_data_streams.csv' } else { @() }
$BitsRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'bits_jobs.csv' } else { @() }
$AdvancedRows = if ($InputMode -eq 'ScanReport') { Get-ReportRows 'advanced_registry.csv' } else { @() }
$DefenderPath = Join-Path $ScanReportDir 'defender_preferences.txt'

$Cases = New-Object System.Collections.Generic.List[object]
$caseNumber = 0

function Add-Case {
    param([string]$Type, [string]$Key, [string]$Title, [string]$Risk, [string]$Reason, [object]$Rows = @())
    $existing = @($Cases | Where-Object { $_.EntityType -eq $Type -and $_.EntityKey -eq $Key })
    if ($existing) {
        if ($Reason -and @($existing[0].ReasonParts | Where-Object { $_ -ceq $Reason }).Count -eq 0) {
            $existing[0].ReasonParts.Add($Reason)
            $existing[0].Reason = ($existing[0].ReasonParts -join '; ')
        }
        $existing[0].Rows += @($Rows)
        if ($Risk -eq 'High') {
            $existing[0].Risk = 'High'
            if ($Type -eq 'RDP') { $existing[0].Title = '外部 RDP 存在成功登录证据' }
            if ($Type -eq 'RDP' -and $Reason) { $existing[0].Reason = $Reason }
        }
        return $existing[0]
    }
    $script:caseNumber++
    $case = [PSCustomObject]@{
        CaseId = Get-UniqueCaseId 'R' $script:caseNumber
        EntityType = $Type; EntityKey = $Key; Title = $Title
        Risk = $Risk; Reason = $Reason
        ReasonParts = New-Object 'System.Collections.Generic.List[string]'
        Rows = @($Rows)
    }
    if ($Reason) { $case.ReasonParts.Add($Reason) }
    $Cases.Add($case)
    return $case
}

foreach ($finding in $Findings) {
    switch ($finding.Category) {
        'Process' {
            $row = @($ProcessRows | Where-Object { $_.Path -eq (($finding.Detail -split ';')[0]) -or $_.ProcessName -eq (($finding.Title -replace '^高风险进程 ', '').Trim()) }) | Select-Object -First 1
            $fallbackPath = (($finding.Detail -split ';')[0]).Trim()
            $key = if ($row.Path) { $row.Path } elseif ($fallbackPath -match '^[A-Za-z]:\\') { $fallbackPath } else { $finding.Title }
            Add-Case 'Process' $key $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'Network' {
            $detail = $finding.Detail
            $processName = $finding.Title -replace '^高风险网络连接 ', ''
            $row = @($NetworkRows | Where-Object { $_.ProcessName -eq ($processName -replace ' PID=.*$','') -and $_.Risk -eq 'High' }) | Select-Object -First 1
            $key = if ($row.ProcessPath) { $row.ProcessPath } elseif ($row.PID) { "PID=$($row.PID)" } else { $finding.Title }
            Add-Case 'Process' $key "与网络连接关联的可疑对象 $processName" $finding.Risk $detail $row | Out-Null
        }
        'Service' {
            $name = $finding.Title -replace '^需重点核实服务 ', ''
            $row = @($ServiceRows | Where-Object { $_.ServiceName -eq $name }) | Select-Object -First 1
            Add-Case 'Service' $name $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'ScheduledTask' {
            $name = $finding.Title -replace '^计划任务需核实 ', ''
            $taskPath = if ($finding.Detail -match 'TaskPath=([^;]+)') { $matches[1] } else { '' }
            $row = @($TaskRows | Where-Object { $_.TaskName -eq $name -and (!$taskPath -or $_.TaskPath -eq $taskPath) }) | Select-Object -First 1
            $key = if ($row.TaskPath) { "$($row.TaskPath)|$name" } else { $name }
            Add-Case 'ScheduledTask' $key $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'Defender' {
            Add-Case 'Defender' 'DefenderConfiguration' 'Microsoft Defender 防护配置异常' $finding.Risk $finding.Detail | Out-Null
        }
        'RDP' {
            $address = if ($finding.Detail -match '外部地址[= ]([^； ;]+)') { $matches[1] } elseif ($finding.Detail -match '连接.*?([0-9a-fA-F:.]+)\s*->') { $matches[1] } else { $finding.Title }
            $title = if ($finding.Risk -eq 'High' -or $finding.Detail -match 'EventId=4624.*LogonType=10') { '外部 RDP 存在成功登录证据' } else { '外部 RDP 连接需要核实' }
            Add-Case 'RDP' $address $title $finding.Risk $finding.Detail | Out-Null
        }
        'Authentication' {
            Add-Case 'Authentication' 'Winlogon' 'Administrator 自动登录已启用' $finding.Risk $finding.Detail | Out-Null
        }
        'GroupPolicy' {
            $path = if ($finding.Title -match '^组策略脚本需核实\s+(.+)$') { $matches[1] } elseif ($finding.Detail -match 'ScriptPath=([^;]+)') { $matches[1] } else { $finding.Title }
            $row = @($PolicyRows | Where-Object { $_.ScriptPath -eq $path }) | Select-Object -First 1
            $key = if ($path -and $path -ne $finding.Title) { $path } elseif ($finding.Detail -match 'RegistryPath=([^;]+); ValueName=([^;]+)') { "$($matches[1])|$($matches[2])" } else { $finding.Title }
            Add-Case 'GroupPolicy' $key '组策略脚本需要核实' $finding.Risk $finding.Detail $row | Out-Null
        }
        'GroupPolicyRegistry' {
            $registryPath = if ($finding.Detail -match 'RegistryPath=([^;]+)') { Convert-ToRegistryProviderPath $matches[1] } else { '' }
            $valueName = if ($finding.Detail -match 'ValueName=([^;]+)') { $matches[1] } else { '(Unknown)' }
            $key = if ($registryPath) { "$registryPath|$valueName" } else { $finding.Title }
            $row = @($PolicyRegistryRows | Where-Object { (Convert-ToRegistryProviderPath $_.RegistryPath) -eq $registryPath -and $_.ValueName -eq $valueName } | ForEach-Object { $_.RegistryPath = Convert-ToRegistryProviderPath $_.RegistryPath; $_ }) | Select-Object -First 1
            Add-Case 'GroupPolicyRegistry' $key '组策略注册表参数需要核实' $finding.Risk $finding.Detail $row | Out-Null
        }
        'User' {
            $account = if ($finding.Detail -match 'Account=([^;]+)') { $matches[1] } else { $finding.Title -replace '^本地账户需核实 ', '' }
            $row = @($UserRiskRows | Where-Object { $_.AccountName -eq $account -or $_.Name -eq ($account -replace '^.*\\', '') }) | Select-Object -First 1
            Add-Case 'User' $account $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'Startup' {
            $path = if ($finding.Title -match '^启动目录项目需核实\s+(.+)$') { $matches[1] } elseif ($finding.Detail -match 'FullName=([^;]+)') { $matches[1] } else { $finding.Title }
            $row = @($StartupRows | Where-Object { $_.FullName -eq $path }) | Select-Object -First 1
            Add-Case 'Startup' $path $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'RegistryRun' {
            $registryPath = if ($finding.Detail -match 'RegistryPath=([^;]+)') { $matches[1] } else { '' }
            $valueName = if ($finding.Title -match '^Run 启动项需核实\s+(.+)$') { $matches[1] } elseif ($finding.Detail -match 'ValueName=([^;]+)') { $matches[1] } else { $finding.Title }
            $key = if ($registryPath) { "$registryPath|$valueName" } else { $valueName }
            $row = @($RunRows | Where-Object { $_.RegistryPath -eq $registryPath -and $_.ValueName -eq $valueName }) | Select-Object -First 1
            Add-Case 'RegistryRun' $key $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'IFEO' {
            $registryPath = if ($finding.Detail -match 'RegistryPath=([^;]+)') { Convert-ToRegistryProviderPath $matches[1] } else { '' }
            $image = if ($finding.Title -match '^IFEO 映像劫持需核实\s+(.+)$') { $matches[1] } else { $finding.Title }
            $key = if ($registryPath) { $registryPath } else { $image }
            $row = if ($registryPath) {
                @($IfeoRows | Where-Object { (Convert-ToRegistryProviderPath $_.RegistryPath) -eq $registryPath } | ForEach-Object { $_.RegistryPath = Convert-ToRegistryProviderPath $_.RegistryPath; $_ }) | Select-Object -First 1
            } else {
                @($IfeoRows | Where-Object { $_.Image -eq $image }) | Select-Object -First 1
            }
            Add-Case 'IFEO' $key $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'Hosts' { Add-Case 'Hosts' 'HostsFile' $finding.Title $finding.Risk $finding.Detail | Out-Null }
        'Proxy' { Add-Case 'Proxy' 'ProxyConfiguration' $finding.Title $finding.Risk $finding.Detail | Out-Null }
        'WMI' { Add-Case 'WMI' 'WMISubscription' $finding.Title $finding.Risk $finding.Detail | Out-Null }
        'Webshell' {
            $path = if ($finding.Title -match '^Web 脚本内容需核实\s+(.+)$') { $matches[1] } else { $finding.Title }
            $row = @($WebRows | Where-Object { $_.FullName -eq $path }) | Select-Object -First 1
            Add-Case 'Webshell' $path $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'ADS' {
            $path = if ($finding.Title -match '^发现 NTFS 备用数据流\s+(.+)$') { $matches[1] } else { $finding.Title }
            $stream = if ($finding.Detail -match 'Stream=([^;]+)') { $matches[1] } else { '' }
            $key = if ($stream) { "$path|$stream" } else { $path }
            $row = @($AdsRows | Where-Object { $_.Path -eq $path -and (!$stream -or $_.Stream -eq $stream) }) | Select-Object -First 1
            Add-Case 'ADS' $key $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'BITS' {
            $name = if ($finding.Title -match '^BITS 任务需核实\s+(.+)$') { $matches[1] } else { $finding.Title }
            $row = @($BitsRows | Where-Object { $_.DisplayName -eq $name }) | Select-Object -First 1
            Add-Case 'BITS' $name $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
        'AdvancedRegistry' {
            $registryPath = if ($finding.Detail -match 'RegistryPath=([^;]+)') { $matches[1] } else { '' }
            $valueName = if ($finding.Title -match '^高级注册表值需核实\s+(.+)$') { $matches[1] } else { $finding.Title }
            $key = if ($registryPath) { "$registryPath|$valueName" } else { $valueName }
            $row = @($AdvancedRows | Where-Object { $_.RegistryPath -eq $registryPath -and $_.ValueName -eq $valueName }) | Select-Object -First 1
            Add-Case 'AdvancedRegistry' $key $finding.Title $finding.Risk $finding.Detail $row | Out-Null
        }
    }
}

if ($Findings.Count -eq 0) {
    $emptyInstructions = @(
        '# Windows 主机处置建议',
        '',
        "扫描报告目录：$ScanReportDir",
        '',
        '本次扫描报告中没有发现 High 或 Review 风险项目。',
        '当前没有需要生成处置命令的异常对象。',
        '',
        '注意：这不等于主机绝对安全，只表示本次扫描规则没有形成需要处置的风险发现。',
        '技术人员仍可查看 scan_transcript.txt、scan_check_status.csv 和其他技术报告。'
    )
    $emptyCommands = @(
        '# 本次扫描没有 High 或 Review 风险项目。',
        '# 没有生成任何处置命令。',
        '# 本文件不会执行任何命令。'
    )
    [IO.File]::WriteAllLines((Join-Path $OutputDir '客户处置说明.txt'), [string[]]$emptyInstructions, (New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllLines((Join-Path $OutputDir '证据采集命令.ps1'), [string[]]$emptyCommands, (New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllLines((Join-Path $OutputDir '确认后处置命令.ps1'), [string[]]@('# 本次扫描没有 High 或 Review 风险项目。'), (New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllLines((Join-Path $OutputDir '处置对象清单.csv'), [string[]]@('"CaseId","Risk","EntityType","EntityKey","Title","Reason"'), (New-Object Text.UTF8Encoding($true)))
    Write-Host '本次扫描没有 High 或 Review 风险项目，未生成处置命令。' -ForegroundColor Green
    Write-Host "客户说明：$(Join-Path $OutputDir '客户处置说明.txt')" -ForegroundColor Cyan
    exit 0
}

$Instructions = New-Object System.Collections.Generic.List[string]
$EvidenceCommands = New-Object System.Collections.Generic.List[string]
$RemediationCommands = New-Object System.Collections.Generic.List[string]
Add-Line $Instructions '# Windows 主机处置步骤'
Add-Line $Instructions "报告：$ScanReportDir"
foreach ($warning in $ReportWarnings) { Add-Line $Instructions "报告降级提示：$warning" }
if ($InputMode -eq 'ObjectList') {
    Add-Line $Instructions '输入模式：处置对象摘要；原始扫描明细不完整，只生成可安全确定的核实步骤。'
}
Add-Line $Instructions ''

Add-Line $EvidenceCommands '# Windows 主机证据采集命令'
Add-ExplainedCommand $EvidenceCommands '指定本次扫描报告目录，后续证据保存到该目录下。' "`$ScanReportDir = $(Quote-PsString $ScanReportDir)"
Add-ExplainedCommand $EvidenceCommands '指定证据文件保存目录。' "`$EvidenceDir = Join-Path `$ScanReportDir 'RemediationEvidence'"
Add-ExplainedCommand $EvidenceCommands '创建证据目录；目录已存在时不报错。' 'New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null'
Add-Line $EvidenceCommands ''
Add-Line $RemediationCommands '# Windows 主机确认后处置命令'
Add-Line $RemediationCommands '# 所有命令默认注释；必须由技术人员核实证据后手工取消注释。'
Add-Line $RemediationCommands ''

foreach ($case in $Cases) {
    Add-Line $Instructions ('=' * 64)
    Add-Line $Instructions "[$($case.CaseId)] $($case.Risk) $($case.Title)"
    Add-Line $Instructions "对象：$($case.EntityKey)"
    Add-Line $Instructions "扫描依据：$($case.Reason)"
    switch ($case.EntityType) {
        'Process' {
            Add-Line $Instructions '第1步：核对文件哈希、签名、当前路径和当前进程命令行；保存证据。'
            Add-Line $Instructions '第2步：确认文件不是系统或业务文件后，按路径停止当前进程，再隔离或删除文件。'
            Add-Line $Instructions '第3步：确认该路径不存在运行中的进程，文件按预期隔离或删除。'
        }
        'Service' {
            Add-Line $Instructions '第1步：查看服务路径、启动账户、当前状态，并导出服务注册表。'
            Add-Line $Instructions '第2步：确认服务无业务用途后，先停止服务；确认无业务影响后再禁用服务。'
            Add-Line $Instructions '第3步：观察并确认服务已停止、已禁用且无业务影响后，再删除服务注册，最后重新查询验证。'
        }
        'RDP' {
            Add-Line $Instructions '第1步：查看该 IP 最近 24 小时的 4624、4625、4778、4779 事件，并查看当前 RDP 会话。'
            if ($case.Risk -eq 'High') {
                Add-Line $Instructions '第2步：确认不是授权运维来源后，先封堵该 IP 的入站 RDP，再使用查到的会话 ID 执行 logoff。'
                Add-Line $Instructions '第3步：重新查看会话和安全日志，确认该 IP 没有新的登录。'
            } else {
                Add-Line $Instructions '第2步：只有确认存在未授权会话后，才使用会话 ID 执行 logoff；仅有 TCP 连接时不要执行 logoff。'
                Add-Line $Instructions '第3步：重新查看连接和安全日志，确认是否出现成功登录证据。'
            }
        }
        'Defender' {
            Add-Line $Instructions '第1步：查看实时防护状态和实际排除项，确认是否有企业策略或第三方防护接管。'
            Add-Line $Instructions '第2步：确认配置未获授权后，恢复实时防护，并只移除扫描报告列出的排除项。'
            Add-Line $Instructions '第3步：重新查看 Defender 配置，确认实时防护开启且排除项已消除。'
        }
        'Authentication' {
            Add-Line $Instructions '第1步：查看 AutoAdminLogon、默认账户和域配置，确认业务用途。'
            Add-Line $Instructions '第2步：确认不是业务要求后关闭自动登录，并轮换相关账户凭据。'
            Add-Line $Instructions '第3步：重新查看 Winlogon 配置，确认 AutoAdminLogon 已为 0。'
        }
        'GroupPolicy' {
            Add-Line $Instructions '第1步：查看脚本内容、哈希、策略来源和引用关系，并先保存副本。'
            Add-Line $Instructions '第2步：确认脚本未授权后，从正确的本地或域策略来源移除。'
            Add-Line $Instructions '第3步：重新执行组策略并核对脚本路径，确认脚本不会被重新下发。'
        }
        'GroupPolicyRegistry' { Add-Line $Instructions '第1步：查看具体注册表路径、值名、数据和组策略来源。'; Add-Line $Instructions '第2步：确认配置未授权后，从正确的本地或域策略来源清理。'; Add-Line $Instructions '第3步：重新生成 gpresult 并读取该值，确认配置没有被重新下发。' }
        'User' {
            Add-Line $Instructions '第1步：查看账户状态、SID、最后登录时间及 Administrators/RDP 组成员关系。'
            Add-Line $Instructions '第2步：确认账户不是业务、运维或域同步账户后，禁用该账户。'
            Add-Line $Instructions '第3步：重新查看账户状态和组成员关系，确认账户已禁用且没有新的登录。'
        }
        'ScheduledTask' {
            Add-Line $Instructions '第1步：导出任务 XML，查看触发器、执行目标、参数和运行账户。'
            Add-Line $Instructions '第2步：确认任务未授权后，先禁用任务并观察业务影响。'
            Add-Line $Instructions '第3步：确认无业务影响后删除任务，再重新查询确认任务已消失。'
        }
        'Startup' { Add-Line $Instructions '第1步：查看启动项目目标、参数、签名和来源。'; Add-Line $Instructions '第2步：确认未授权后，先备份并从对应启动目录移除。'; Add-Line $Instructions '第3步：重新登录或重启维护窗口后复查启动项目。' }
        'RegistryRun' { Add-Line $Instructions '第1步：查看 Run/RunOnce 值、目标路径、签名和来源。'; Add-Line $Instructions '第2步：确认未授权后，备份并删除对应注册表值。'; Add-Line $Instructions '第3步：重新读取对应 Run/RunOnce 路径确认值已消失。' }
        'IFEO' { Add-Line $Instructions '第1步：查看 IFEO 注册表路径和值，确认 Debugger/VerifierDlls 用途。'; Add-Line $Instructions '第2步：确认未授权后，按具体值删除或恢复配置。'; Add-Line $Instructions '第3步：重新读取 IFEO 路径确认配置已清理。' }
        'Hosts' { Add-Line $Instructions '第1步：保存 hosts 原文并确认每个 IP/域名映射用途。'; Add-Line $Instructions '第2步：确认未授权后，由技术人员备份并删除对应行。'; Add-Line $Instructions '第3步：重新读取 hosts，确认只保留授权条目。' }
        'Proxy' { Add-Line $Instructions '第1步：保存用户代理和 WinHTTP 代理配置，确认是否为企业代理。'; Add-Line $Instructions '第2步：确认未授权后按组织网络变更流程清理代理。'; Add-Line $Instructions '第3步：重新查询用户和 WinHTTP 代理确认配置。' }
        'WMI' { Add-Line $Instructions '第1步：导出 Filter、Consumer、Binding 完整属性和关联关系。'; Add-Line $Instructions '第2步：确认消费者执行内容未授权后，按 Binding、Consumer、Filter 顺序注销。'; Add-Line $Instructions '第3步：重新查询 WMI 订阅，确认对象已消失。' }
        'Webshell' { Add-Line $Instructions '第1步：保存脚本内容、哈希、签名和 Web/IIS 来源。'; Add-Line $Instructions '第2步：确认未授权后，从正确发布源移除或隔离脚本。'; Add-Line $Instructions '第3步：重新扫描 Web 目录并查看访问日志。' }
        'ADS' { Add-Line $Instructions '第1步：保存 ADS 路径、流名和长度，并确认文件归属。'; Add-Line $Instructions '第2步：确认未授权后，先备份文件再清理指定备用流。'; Add-Line $Instructions '第3步：重新查询该文件流，确认目标流已消失。' }
        'BITS' { Add-Line $Instructions '第1步：保存任务所有者、状态、远程地址和本地目标。'; Add-Line $Instructions '第2步：确认未授权后，按任务名称注销 BITS 任务。'; Add-Line $Instructions '第3步：重新查询所有用户 BITS 任务确认任务已消失。' }
        'AdvancedRegistry' { Add-Line $Instructions '第1步：导出具体注册表路径和值，并确认业务来源。'; Add-Line $Instructions '第2步：确认未授权后，按变更流程清理具体值。'; Add-Line $Instructions '第3步：重新读取该路径确认配置已恢复。' }
    }
    Add-Line $Instructions ''

    Add-Line $EvidenceCommands ('# ' + ('=' * 66))
    Add-Line $EvidenceCommands "# $($case.CaseId) $($case.Title)"
    Add-Line $EvidenceCommands "# 对象：$($case.EntityKey)"
    Add-Line $EvidenceCommands "# 原因：$($case.Reason)"
    Add-Line $RemediationCommands ('# ' + ('=' * 66))
    Add-Line $RemediationCommands "# $($case.CaseId) $($case.Title)"

    switch ($case.EntityType) {
        'Process' {
            $row = @($case.Rows) | Select-Object -First 1
            $path = if ($row.Path) { [string]$row.Path } elseif ($case.EntityKey -match '^[A-Za-z]:\\') { [string]$case.EntityKey } else { '' }
            $pidText = [string]$row.PID
            if ($InputMode -eq 'ObjectList' -and -not $path) {
                Add-Line $EvidenceCommands '# ObjectList 模式没有进程路径明细，无法生成安全的路径处置命令。'
            }
            if ($path) {
                Add-EvidenceCommand $EvidenceCommands '计算文件 SHA-256，用于和扫描报告中的哈希比对。' "Get-FileHash -LiteralPath $(Quote-PsString $path) -Algorithm SHA256" "$($case.CaseId)_hash.txt"
                Add-EvidenceCommand $EvidenceCommands '读取文件数字签名，确认发布者和签名状态。' "Get-AuthenticodeSignature -LiteralPath $(Quote-PsString $path)" "$($case.CaseId)_signature.txt"
                Add-EvidenceCommand $EvidenceCommands '读取文件基本属性，保留创建和修改时间。' "Get-Item -LiteralPath $(Quote-PsString $path) | Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc" "$($case.CaseId)_file.txt"
                Add-EvidenceCommand $EvidenceCommands '读取文件访问控制列表，确认谁可以修改该文件。' "Get-Acl -LiteralPath $(Quote-PsString $path)" "$($case.CaseId)_acl.txt"
                Add-EvidenceCopyCommand $EvidenceCommands '复制样本到证据目录；复制成功或失败结果均保存。' "try { Copy-Item -LiteralPath $(Quote-PsString $path) -Destination `$EvidenceDir -Force -ErrorAction Stop; '证据复制成功' } catch { '证据复制失败：' + `$_.Exception.Message }" "$($case.CaseId)_copy.txt"
                Add-ExplainedCommand $EvidenceCommands '按完整文件路径查找当前仍在运行的进程。' "`$CurrentProcesses = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { `$_.ExecutablePath -and `$_.ExecutablePath -ieq $(Quote-PsString $path) })"
                Add-EvidenceCommand $EvidenceCommands '显示当前进程的 PID、父进程和命令行。' "`$CurrentProcesses | Select-Object ProcessId, ParentProcessId, ExecutablePath, CommandLine" "$($case.CaseId)_process.txt"
            }
            if ($pidText -match '^\d+$') {
                Add-Line $RemediationCommands '# 第2步：确认当前进程路径仍与扫描路径一致后，同时取消下面整个代码块的注释。'
                Add-EvidenceCommand $EvidenceCommands '查看扫描时 PID 当前对应的进程，仅用于对照，不能直接据此处置。' "Get-CimInstance Win32_Process -Filter 'ProcessId=$pidText' | Select-Object ProcessId, ParentProcessId, ExecutablePath, CommandLine" "$($case.CaseId)_scan_pid.txt"
                Add-Line $RemediationCommands '# 注意：PID 只代表扫描时的进程，处置前必须重新确认 PID 和路径一致。'
                Add-Line $RemediationCommands '# 说明：以下单条命令会按当前文件路径查找并停止匹配进程，不能只取消其中一部分。'
                Add-Line $RemediationCommands "# @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { `$_.ExecutablePath -and `$_.ExecutablePath -ieq $(Quote-PsString $path) }) | ForEach-Object { Stop-Process -Id `$_.ProcessId -Force }"
            }
            if ($path) {
                Add-Line $RemediationCommands "# 第2步：确认已完成证据复制且文件确认为恶意后，删除文件。"
                Add-ExplainedCommand $RemediationCommands '确认样本已备份且确定为恶意后删除文件。' "Remove-Item -LiteralPath $(Quote-PsString $path) -Force" -Commented
                Add-EvidenceCommand $EvidenceCommands '检查样本路径是否仍然存在。' "Test-Path -LiteralPath $(Quote-PsString $path)" "$($case.CaseId)_path.txt"
            }
        }
        'Service' {
            $row = @($case.Rows) | Select-Object -First 1
            $name = $case.EntityKey
            if ($InputMode -eq 'ObjectList') { Add-Line $EvidenceCommands '# ObjectList 模式没有完整 service_risk.csv，只生成服务名级别核实命令。' }
            Add-EvidenceCommand $EvidenceCommands '查看服务的可执行路径、启动类型和账户。' "sc.exe qc $(Quote-PsString $name)" "$($case.CaseId)_service_qc.txt"
            Add-ExplainedCommand $EvidenceCommands '设置服务注册表证据文件的保存路径。' "`$ServiceRegPath = Join-Path `$EvidenceDir $(Quote-PsString "$($case.CaseId)_service.reg")"
            Add-EvidenceCommand $EvidenceCommands '导出服务注册表配置，保留处置前证据；命令输出另存为状态文件。' "reg.exe export $(Quote-PsString ("HKLM\SYSTEM\CurrentControlSet\Services\$name")) `$ServiceRegPath /y" "$($case.CaseId)_service_export.txt"
            Add-EvidenceCommand $EvidenceCommands '读取服务注册表详细配置。' "Get-ItemProperty -LiteralPath $(Quote-PsString ("HKLM:\SYSTEM\CurrentControlSet\Services\$name"))" "$($case.CaseId)_service_registry.txt"
            Add-EvidenceCommand $EvidenceCommands '查看服务当前状态和进程 ID。' "sc.exe queryex $(Quote-PsString $name)" "$($case.CaseId)_service_query.txt"
            Add-Line $RemediationCommands '# 第2步：确认服务路径和业务归属后，只取消下面“停止服务”命令。'
            Add-ExplainedCommand $RemediationCommands '停止确认属于恶意对象的服务。' "sc.exe stop $(Quote-PsString $name)" -Commented
            Add-Line $RemediationCommands '# 第3步：确认停止服务没有业务影响后，只取消下面“禁用服务”命令。'
            Add-ExplainedCommand $RemediationCommands '禁止该服务下次自动启动。' "sc.exe config $(Quote-PsString $name) start= disabled" -Commented
            Add-Line $RemediationCommands '# 第4步：确认服务已停止、已禁用且无业务影响后，才取消下面“删除服务”命令。删除后使用证据文件中的 sc.exe query 复查。'
            Add-ExplainedCommand $RemediationCommands '删除已确认恶意的服务注册；Windows 可能先将服务标记为删除。' "sc.exe delete $(Quote-PsString $name)" -Commented
            Add-EvidenceCommand $EvidenceCommands '复查服务是否仍存在及其当前状态；查询失败必须保留错误。' "Get-Service -Name $(Quote-PsString $name) -ErrorAction Stop" "$($case.CaseId)_service_status.txt"
            Add-EvidenceCommand $EvidenceCommands '用服务控制管理器复查服务是否已不存在或仍处于标记删除状态。' "sc.exe query $(Quote-PsString $name)" "$($case.CaseId)_service_query_after.txt"
        }
        'ScheduledTask' {
            $row = @($case.Rows) | Select-Object -First 1
            $name = [string]$row.TaskName
            $path = [string]$row.TaskPath
            if ($name) {
                Add-Line $RemediationCommands '# 第2步：确认任务动作和来源后，禁用并删除计划任务。'
            Add-EvidenceCopyCommand $EvidenceCommands '导出计划任务 XML，查看触发器、执行程序和参数。' "Export-ScheduledTask -TaskName $(Quote-PsString $name) -TaskPath $(Quote-PsString $path)" "$($case.CaseId)_task.xml"
                Add-ExplainedCommand $RemediationCommands '禁用已确认恶意的计划任务。' "Disable-ScheduledTask -TaskName $(Quote-PsString $name) -TaskPath $(Quote-PsString $path)" -Commented
                Add-ExplainedCommand $RemediationCommands '删除已确认恶意的计划任务。' "Unregister-ScheduledTask -TaskName $(Quote-PsString $name) -TaskPath $(Quote-PsString $path) -Confirm:`$false" -Commented
            }
        }
        'Defender' {
            Add-EvidenceCommand $EvidenceCommands '读取 Defender 实时防护状态和所有排除项。' 'Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension, DisableRealtimeMonitoring' "$($case.CaseId)_defender_preferences.txt"
            Add-EvidenceCommand $EvidenceCommands '读取 Defender 当前运行模式和实时防护状态；查询失败必须保留错误。' 'Get-MpComputerStatus -ErrorAction Stop | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled' "$($case.CaseId)_defender_status.txt"
            Add-EvidenceCopyCommand $EvidenceCommands '导出组策略结果，用于确认 Defender 配置是否由策略下发。' "gpresult.exe /h (Join-Path `$EvidenceDir 'defender-gpresult.html') /f" 'defender-gpresult.txt'
            if ($InputMode -eq 'ObjectList') { Add-Line $EvidenceCommands '# ObjectList 模式没有 Defender 排除项明细，只生成状态核实，不生成移除命令。' }
            Add-Line $RemediationCommands '# 确认没有企业策略或第三方防护接管后，再由技术人员取消注释：'
            Add-Line $RemediationCommands '# 第2步：先恢复实时防护，再只移除本报告列出的实际排除项。'
            if ($InputMode -eq 'ObjectList') { Add-Line $RemediationCommands '# ObjectList 模式没有 Defender 排除项明细，只能核实状态，不能生成排除项移除命令。' }
            Add-ExplainedCommand $RemediationCommands '恢复 Defender 实时防护；如果由企业策略接管，先按策略流程处理。' 'Set-MpPreference -DisableRealtimeMonitoring $false' -Commented
            foreach ($exclusion in @($DefenderExclusionRows | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.Value) })) {
                if ($exclusion.Type -eq 'Path') {
                    $impact = if ([string]$exclusion.Value -match '^(?i)C:\\?$') { '该排除项覆盖整个 C:\，可能触发大量扫描并影响性能；必须先确认不是企业策略。' } else { '' }
                    Add-ExplainedCommand $RemediationCommands "移除扫描报告中的路径排除项 $($exclusion.Value)。$impact" "Remove-MpPreference -ExclusionPath $(Quote-PsString $exclusion.Value)" -Commented
                }
                elseif ($exclusion.Type -eq 'Process') { Add-ExplainedCommand $RemediationCommands "移除扫描报告中的进程排除项 $($exclusion.Value)。" "Remove-MpPreference -ExclusionProcess $(Quote-PsString $exclusion.Value)" -Commented }
                elseif ($exclusion.Type -eq 'Extension') { Add-ExplainedCommand $RemediationCommands "移除扫描报告中的扩展名排除项 $($exclusion.Value)。" "Remove-MpPreference -ExclusionExtension $(Quote-PsString $exclusion.Value)" -Commented }
            }
        }
        'RDP' {
            Add-EvidenceCommand $EvidenceCommands '查看该外部 IP 最近 24 小时的 RDP 成功、失败、重连和断开事件。' "Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625,4778,4779; StartTime=(Get-Date).AddHours(-24) } | Where-Object { `$_.Message -match $(Quote-PsString $case.EntityKey) } | Format-List TimeCreated, Id, Message" "$($case.CaseId)_rdp_events.txt"
            Add-EvidenceCommand $EvidenceCommands '查看该 IP 当前连接到本机 3389 端口的 TCP 会话和所属进程；查询失败必须保留错误。' "Get-NetTCPConnection -LocalPort 3389 -RemoteAddress $(Quote-PsString $case.EntityKey) -ErrorAction Stop | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess" "$($case.CaseId)_rdp_connections.txt"
            Add-EvidenceCommand $EvidenceCommands '列出当前远程桌面会话，后续 logoff 使用这里的会话 ID。' 'quser' "$($case.CaseId)_rdp_sessions.txt"
            if ($case.Risk -eq 'High') {
                Add-Line $RemediationCommands '# 第2步：确认该 IP 未授权后，先取消下面的防火墙封堵命令，再注销会话。'
                Add-ExplainedCommand $RemediationCommands "阻止 $($case.EntityKey) 向本机发起入站连接，防止注销后立即重连。" "New-NetFirewallRule -DisplayName $(Quote-PsString ("Block_RDP_$($case.EntityKey)")) -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress $(Quote-PsString $case.EntityKey) -Action Block -Profile Any" -Commented
                Add-Line $RemediationCommands '# 然后将下面的 <SessionId> 替换为 quser 和安全事件核对出的实际会话 ID。'
                Add-ExplainedCommand $RemediationCommands '注销指定的远程桌面会话，结束该来源当前登录；先用 quser 和安全事件确认会话 ID。' 'logoff <SessionId>' -Commented
                Add-Line $RemediationCommands '# 第3步：重新执行 quser 和上面的安全日志查询，确认该来源没有新的会话。'
            } else {
                Add-Line $RemediationCommands '# 当前只有 TCP 连接证据，未确认登录成功；不要执行 logoff。'
                Add-Line $RemediationCommands '# 只有在证据确认存在未授权会话后，才由技术人员补充具体 SessionId 的 logoff 命令。'
            }
        }
        'Authentication' {
            Add-Line $RemediationCommands '# 第2步：确认不是业务要求后，关闭自动登录并轮换相关账户凭据。'
            Add-ExplainedCommand $RemediationCommands '关闭 Windows 自动登录开关；执行后仍需轮换相关账户凭据。' "Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name AutoAdminLogon -Value '0'" -Commented
            Add-EvidenceCommand $EvidenceCommands '读取自动登录开关、默认用户名和默认域。' "Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object AutoAdminLogon, DefaultUserName, DefaultDomainName" "$($case.CaseId)_winlogon.txt"
        }
        'GroupPolicy' {
            Add-EvidenceCommand $EvidenceCommands '读取组策略脚本内容，确认它实际执行什么。' "Get-Content -LiteralPath $(Quote-PsString $case.EntityKey) -Raw" "$($case.CaseId)_policy_content.txt"
            Add-EvidenceCommand $EvidenceCommands '计算组策略脚本哈希，固定证据版本。' "Get-FileHash -LiteralPath $(Quote-PsString $case.EntityKey) -Algorithm SHA256" "$($case.CaseId)_policy_hash.txt"
            Add-EvidenceCopyCommand $EvidenceCommands '复制组策略脚本到证据目录，删除前保留副本。' "try { Copy-Item -LiteralPath $(Quote-PsString $case.EntityKey) -Destination `$EvidenceDir -Force -ErrorAction Stop; '证据复制成功' } catch { '证据复制失败：' + `$_.Exception.Message }" "$($case.CaseId)_policy_copy.txt"
            Add-EvidenceCommand $EvidenceCommands '查看本地计算机启动/关机脚本配置，确认脚本是否仍被引用；查询失败必须保留错误。' "Get-Content -LiteralPath 'C:\Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini' -ErrorAction Stop" "$($case.CaseId)_machine_scripts.ini.txt"
            Add-EvidenceCommand $EvidenceCommands '查看本地用户登录/注销脚本配置，确认脚本是否仍被引用；查询失败必须保留错误。' "Get-Content -LiteralPath 'C:\Windows\System32\GroupPolicy\User\Scripts\scripts.ini' -ErrorAction Stop" "$($case.CaseId)_user_scripts.ini.txt"
            Add-EvidenceCopyCommand $EvidenceCommands '生成组策略结果，区分本地策略和域策略来源。' "gpresult.exe /h (Join-Path `$EvidenceDir 'group-policy-gpresult.html') /f" 'group-policy-gpresult.txt'
            Add-Line $RemediationCommands '# 第2步：确认脚本来源为未授权后，先备份并从正确的本地或域策略来源移除。'
            Add-Line $RemediationCommands '# 先在 scripts.ini 中确认对应脚本编号，再清理该编号的完整配置段；不要按猜测删除组策略注册表项。'
            Add-Line $RemediationCommands '# 如果由域策略下发，必须在域控或中央策略平台清理，不能只删除本地文件。'
            Add-ExplainedCommand $RemediationCommands '删除已确认未授权的本地组策略脚本；域策略脚本必须从域策略源移除。' "Remove-Item -LiteralPath $(Quote-PsString $case.EntityKey) -Force" -Commented
            Add-EvidenceCommand $EvidenceCommands '确认组策略脚本路径是否仍然存在。' "Test-Path -LiteralPath $(Quote-PsString $case.EntityKey)" "$($case.CaseId)_policy_path.txt"
        }
        'GroupPolicyRegistry' {
            $row = @($case.Rows) | Select-Object -First 1
            $registryPath = [string]$row.RegistryPath
            $valueName = [string]$row.ValueName
            if ($registryPath -and $valueName) {
                Add-EvidenceCommand $EvidenceCommands '读取该组策略注册表值及其当前数据。' "Get-ItemProperty -LiteralPath $(Quote-PsString $registryPath) -Name $(Quote-PsString $valueName) -ErrorAction Stop | Select-Object $(Quote-PsString $valueName)" "$($case.CaseId)_policy_registry.txt"
            } else {
                Add-EvidenceCommand $EvidenceCommands '读取组策略注册表报告，保留摘要模式下可用的证据。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'group_policy_script_registry.csv')" "$($case.CaseId)_policy_registry.txt"
            }
            Add-EvidenceCopyCommand $EvidenceCommands '生成组策略结果，确认配置来自本地策略还是域策略。' "gpresult.exe /h (Join-Path `$EvidenceDir 'group-policy-registry-gpresult.html') /f" 'group-policy-registry-gpresult.txt'
            Add-Line $RemediationCommands '# 该对象是组策略注册表配置，不是脚本文件；不要执行 Remove-Item 删除文件。'
            Add-Line $RemediationCommands '# 确认未授权后，从对应本地策略或域策略源清理；不生成猜测性的注册表删除命令。'
        }
        'User' {
            $row = @($case.Rows) | Select-Object -First 1
            $account = if ($row.AccountName) { [string]$row.AccountName } else { [string]$case.EntityKey }
            $name = if ($row.Name) { [string]$row.Name } else { ($account -replace '^.*\\', '') }
            Add-EvidenceCommand $EvidenceCommands '读取账户启用状态、SID、最后登录和密码策略；查询失败必须保留错误。' "Get-LocalUser -Name $(Quote-PsString $name) -ErrorAction Stop | Select-Object Name, Enabled, SID, LastLogon, PasswordRequired, PasswordExpires, Description" "$($case.CaseId)_user.txt"
            Add-EvidenceCommand $EvidenceCommands '通过内置 SID 检查账户是否属于本地 Administrators 组；查询失败必须保留错误。' "`$Group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop; Get-LocalGroupMember -Group `$Group -ErrorAction Stop | Where-Object { `$_.Name -eq $(Quote-PsString $account) -or `$_.Name -like ('*\' + $(Quote-PsString $name)) }" "$($case.CaseId)_administrators.txt"
            Add-EvidenceCommand $EvidenceCommands '通过内置 SID 检查账户是否属于 Remote Desktop Users 组；查询失败必须保留错误。' "`$Group = Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction Stop; Get-LocalGroupMember -Group `$Group -ErrorAction Stop | Where-Object { `$_.Name -eq $(Quote-PsString $account) -or `$_.Name -like ('*\' + $(Quote-PsString $name)) }" "$($case.CaseId)_rdp_group.txt"
            Add-Line $RemediationCommands '# 第2步：确认账户不是业务、运维或域同步账户后，禁用该本地账户。'
            Add-ExplainedCommand $RemediationCommands '禁用已确认未授权的本地账户；不直接删除账户，避免误删业务数据。' "Disable-LocalUser -Name $(Quote-PsString $name)" -Commented
            Add-EvidenceCommand $EvidenceCommands '复查账户是否已经禁用；查询失败必须保留错误。' "Get-LocalUser -Name $(Quote-PsString $name) -ErrorAction Stop | Select-Object Name, Enabled, SID, LastLogon" "$($case.CaseId)_user_after.txt"
        }
        'Startup' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.FullName) { "Where-Object { `$_.FullName -eq $(Quote-PsString ([string]$row.FullName)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该启动项目及其目标，保存启动持久化证据。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'startup_items.csv')$filterPipe" "$($case.CaseId)_startup.txt"
            if ($row.FullName -and $InputMode -eq 'ScanReport') {
                $startupPath = [string]$row.FullName
                Add-EvidenceCommand $EvidenceCommands '读取启动项目文件属性，固定处置前时间和大小证据。' "Get-Item -LiteralPath $(Quote-PsString $startupPath) -ErrorAction Stop | Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc" "$($case.CaseId)_startup_file.txt"
                Add-EvidenceCommand $EvidenceCommands '计算启动项目文件哈希，固定处置前版本。' "Get-FileHash -LiteralPath $(Quote-PsString $startupPath) -Algorithm SHA256 -ErrorAction Stop" "$($case.CaseId)_startup_hash.txt"
                Add-EvidenceCopyCommand $EvidenceCommands '备份启动项目文件；复制成功或失败结果均保存。' "try { Copy-Item -LiteralPath $(Quote-PsString $startupPath) -Destination `$EvidenceDir -Force -ErrorAction Stop; '证据复制成功' } catch { '证据复制失败：' + `$_.Exception.Message }" "$($case.CaseId)_startup_copy.txt"
                Add-Line $RemediationCommands '# 确认未授权并完成证据复制后，才取消下面针对该具体路径的移除命令。'
                Add-ExplainedCommand $RemediationCommands '移除已确认未授权的启动目录项目；仅作用于扫描报告中的具体路径。' "Remove-Item -LiteralPath $(Quote-PsString $startupPath) -Force" -Commented
                Add-EvidenceCommand $EvidenceCommands '复查启动项目文件是否已经移除。' "Test-Path -LiteralPath $(Quote-PsString $startupPath)" "$($case.CaseId)_startup_path_after.txt"
            } else {
                Add-Line $RemediationCommands '# ObjectList 模式没有启动项目路径明细，不生成删除命令。'
            }
        }
        'RegistryRun' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.RegistryPath -and $row.ValueName) { "Where-Object { `$_.RegistryPath -eq $(Quote-PsString ([string]$row.RegistryPath)) -and `$_.ValueName -eq $(Quote-PsString ([string]$row.ValueName)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该 Run/RunOnce 值，确认具体注册表路径和值。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'registry_run_risk.csv')$filterPipe" "$($case.CaseId)_run_values.txt"
            Add-Line $RemediationCommands '# 确认未授权并完成备份后，按报告中的 RegistryPath 和 ValueName 删除单个值。'
            Add-Line $RemediationCommands '# 不生成通用注册表删除命令，避免误删其他启动项。'
        }
        'IFEO' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.RegistryPath) { "Where-Object { `$_.RegistryPath -eq $(Quote-PsString ([string]$row.RegistryPath)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该 IFEO 映像和注册表路径。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'ifeo_risk.csv')$filterPipe" "$($case.CaseId)_ifeo.txt"
            if ($row.RegistryPath) {
                $ifeoPath = Convert-ToRegistryProviderPath ([string]$row.RegistryPath)
                Add-EvidenceCommand $EvidenceCommands '读取该 IFEO 注册表键的实时值，确认配置在取证时仍然存在。' "Get-ItemProperty -LiteralPath $(Quote-PsString $ifeoPath) -ErrorAction Stop | Select-Object Debugger, GlobalFlag, VerifierDlls" "$($case.CaseId)_ifeo_live.txt"
            }
            if ($row.VerifierDlls) {
                $verifierDlls = @(([string]$row.VerifierDlls -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }))
                foreach ($verifierDll in $verifierDlls) {
                    $candidateExpression = if ([IO.Path]::IsPathRooted($verifierDll)) {
                        "@($(Quote-PsString $verifierDll))"
                    } else {
                        "@((Join-Path `$env:windir $(Quote-PsString ("System32\$verifierDll"))), (Join-Path `$env:windir $(Quote-PsString ("SysWOW64\$verifierDll"))))"
                    }
                    $dllLabel = [IO.Path]::GetFileNameWithoutExtension($verifierDll) -replace '[^A-Za-z0-9_-]', '_'
                    Add-EvidenceCommand $EvidenceCommands "查找并核验 IFEO Verifier DLL $verifierDll；未找到时明确记录。" "`$Candidates = $candidateExpression; `$Found = @(`$Candidates | Where-Object { Test-Path -LiteralPath `$_ -PathType Leaf }); if (`$Found.Count -eq 0) { '未找到 Verifier DLL：$verifierDll'; `$Candidates | ForEach-Object { '已检查：' + `$_ } } else { foreach (`$DllPath in `$Found) { Get-Item -LiteralPath `$DllPath | Select-Object FullName, Length, CreationTimeUtc, LastWriteTimeUtc; Get-FileHash -LiteralPath `$DllPath -Algorithm SHA256; Get-AuthenticodeSignature -LiteralPath `$DllPath | Select-Object Path, Status, StatusMessage, SignerCertificate } }" "$($case.CaseId)_ifeo_dll_$dllLabel.txt"
                }
            }
            Add-Line $RemediationCommands '# 确认 Debugger/VerifierDlls 未授权后，按具体 RegistryPath 清理对应值。'
        }
        'Hosts' {
            Add-EvidenceCommand $EvidenceCommands '读取 hosts 文件原文，确认所有非注释条目。' "Get-Content -LiteralPath 'C:\Windows\System32\drivers\etc\hosts'" "$($case.CaseId)_hosts.txt"
            Add-Line $RemediationCommands '# 确认具体映射未授权后，先备份 hosts，再由技术人员删除对应行。'
        }
        'Proxy' {
            Add-EvidenceCommand $EvidenceCommands '读取当前用户代理配置。' "Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer, AutoConfigURL" "$($case.CaseId)_proxy_user.txt"
            Add-EvidenceCommand $EvidenceCommands '读取 WinHTTP 代理配置。' 'netsh winhttp show proxy' "$($case.CaseId)_proxy_winhttp.txt"
            Add-Line $RemediationCommands '# 确认不是企业代理后，按网络变更流程清理代理，不生成通用删除命令。'
        }
        'WMI' {
            Add-EvidenceCommand $EvidenceCommands '读取 WMI 过滤器、消费者和绑定报告。' "Get-ChildItem `$ScanReportDir -Filter 'wmi_*.csv' | ForEach-Object { Get-Content -LiteralPath `$_.FullName }" "$($case.CaseId)_wmi_objects.txt"
            Add-Line $RemediationCommands '# 确认未授权后，必须按具体对象关系先注销 Binding，再注销 Consumer，最后注销 Filter。'
            Add-Line $RemediationCommands '# 不生成删除全部 WMI 订阅的命令；需要技术人员根据证据对象执行 Remove-CimInstance。'
        }
        'Webshell' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.FullName) { "Where-Object { `$_.FullName -eq $(Quote-PsString ([string]$row.FullName)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该 Web 脚本，确认哈希和命中特征。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'web_script_inventory.csv')$filterPipe" "$($case.CaseId)_webshell.txt"
            Add-Line $RemediationCommands '# 确认未授权后，从正确发布源移除或隔离脚本，不生成盲目删除命令。'
        }
        'ADS' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.Path -and $row.Stream) { "Where-Object { `$_.Path -eq $(Quote-PsString ([string]$row.Path)) -and `$_.Stream -eq $(Quote-PsString ([string]$row.Stream)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该 ADS，确认文件路径、流名和长度。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'alternate_data_streams.csv')$filterPipe" "$($case.CaseId)_ads.txt"
            Add-Line $RemediationCommands '# 确认未授权并备份后，针对报告中的具体流名执行清理；不生成清理全部 ADS 的命令。'
        }
        'BITS' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.DisplayName) { "Where-Object { `$_.DisplayName -eq $(Quote-PsString ([string]$row.DisplayName)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该 BITS 任务，确认所有者、远程地址和本地目标。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'bits_jobs.csv')$filterPipe" "$($case.CaseId)_bits.txt"
            Add-Line $RemediationCommands '# 确认任务未授权后，按报告中的任务名称注销；不生成注销全部 BITS 任务的命令。'
        }
        'AdvancedRegistry' {
            $row = @($case.Rows) | Select-Object -First 1
            $filter = if ($row.RegistryPath -and $row.ValueName) { "Where-Object { `$_.RegistryPath -eq $(Quote-PsString ([string]$row.RegistryPath)) -and `$_.ValueName -eq $(Quote-PsString ([string]$row.ValueName)) }" } else { '' }
            $filterPipe = if ($filter) { " | $filter" } else { '' }
            Add-EvidenceCommand $EvidenceCommands '读取该高级注册表值，确认具体路径和值。' "Import-Csv -LiteralPath (Join-Path `$ScanReportDir 'advanced_registry.csv')$filterPipe" "$($case.CaseId)_advanced_registry.txt"
            Add-Line $RemediationCommands '# 确认具体值未授权后，按变更流程清理对应值；不生成通用注册表删除命令。'
        }
    }
    Add-Line $EvidenceCommands ''
    Add-Line $RemediationCommands ''
}

$InstructionsPath = Join-Path $OutputDir '客户处置说明.txt'
$EvidencePath = Join-Path $OutputDir '证据采集命令.ps1'
$RemediationPath = Join-Path $OutputDir '确认后处置命令.ps1'
$CasesPath = Join-Path $OutputDir '处置对象清单.csv'
[IO.File]::WriteAllLines($InstructionsPath, [string[]]$Instructions, (New-Object Text.UTF8Encoding($true)))
[IO.File]::WriteAllLines($EvidencePath, [string[]]$EvidenceCommands, (New-Object Text.UTF8Encoding($true)))
[IO.File]::WriteAllLines($RemediationPath, [string[]]$RemediationCommands, (New-Object Text.UTF8Encoding($true)))
$Cases | Select-Object CaseId, Risk, EntityType, EntityKey, Title, Reason | Export-Csv -LiteralPath $CasesPath -NoTypeInformation -Encoding UTF8

Write-Host "处置建议已生成。" -ForegroundColor Green
Write-Host "客户说明：$InstructionsPath" -ForegroundColor Cyan
Write-Host "证据命令：$EvidencePath" -ForegroundColor Cyan
Write-Host "确认后处置命令：$RemediationPath" -ForegroundColor Cyan
Write-Host "对象清单：$CasesPath" -ForegroundColor Cyan
Write-Host "注意：本脚本没有执行任何生成的处置命令。" -ForegroundColor Yellow
