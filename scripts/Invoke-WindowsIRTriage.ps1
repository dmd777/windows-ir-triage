<#
.SYNOPSIS
    Windows 木马持久化快速初筛脚本
    适用场景：应急响应、日常巡检、入侵排查
    注意事项：必须以管理员权限运行；输出是风险线索，不是感染排除证明
#>

$CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal($CurrentIdentity)
$IsAdmin = $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Error "请以管理员身份运行 PowerShell。未提权时查询结果不完整，脚本已停止。"
    return
}

$ScanId = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportDir = "C:\temp\IR_Scan_$ScanId"
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
$InitialErrorCount = $Error.Count
Start-Transcript -Path "$ReportDir\scan_transcript.txt" -Force | Out-Null

$Context = [ordered]@{
    Hostname = $env:COMPUTERNAME
    UserName = $env:USERNAME
    UserDomain = $env:USERDOMAIN
    ScanId = $ScanId
    ScanStart = (Get-Date).ToUniversalTime().ToString('o')
    PowerShellVersion = $PSVersionTable.PSVersion.ToString()
    ScriptPath = $PSCommandPath
    ScriptSHA256 = if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath -PathType Leaf)) { (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash } else { '' }
    RuleVersion = '20260717.2'
    OS = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
    IPv4 = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -ExpandProperty IPAddress)
}
$Context | ConvertTo-Json -Depth 4 | Out-File "$ReportDir\context.json" -Encoding utf8
$Findings = @()
$CheckStatuses = @()
$WmiSubscriptionTimeoutSeconds = 30
function Add-Finding {
    param([string]$Risk, [string]$Category, [string]$Title, [string]$Detail)
    $script:Findings += [PSCustomObject]@{
        Hostname = $Context.Hostname; ScanId = $Context.ScanId
        Risk = $Risk; Category = $Category; Title = $Title; Detail = $Detail
    }
}

function Add-CheckStatus {
    param(
        [string]$CheckId, [string]$CheckName, [string]$Status,
        [int]$RecordCount = 0, [int]$ErrorCount = 0,
        [string]$OutputFile = '', [string]$ErrorMessage = ''
    )
    $script:CheckStatuses += [PSCustomObject]@{
        CheckId = $CheckId; CheckName = $CheckName; Status = $Status
        RecordCount = $RecordCount; ErrorCount = $ErrorCount
        OutputFile = $OutputFile; ErrorMessage = $ErrorMessage
    }
}

function Convert-TaskTriggersToText {
    param($Triggers)
    if ($null -eq $Triggers) { return '' }
    return (@($Triggers | ForEach-Object {
        if ($null -ne $_) { [string]$_ }
    }) -join ' | ')
}

function Get-EventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    $map = @{}
    try {
        $xml = [xml]$Event.ToXml()
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
        foreach ($data in @($xml.SelectNodes('//e:EventData/e:Data', $ns))) {
            if ($data.GetAttribute('Name')) { $map[$data.GetAttribute('Name')] = [string]$data.InnerText }
        }
    } catch { }
    return $map
}

function Test-IsInternalAddress {
    param([string]$Address)
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }
    if ([Net.IPAddress]::IsLoopback($ip)) { return $true }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
        $bytes = $ip.GetAddressBytes()
        return ($bytes[0] -eq 10 -or
            ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
            ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or
            ($bytes[0] -eq 169 -and $bytes[1] -eq 254))
    }
    if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal) { return $true }
    $bytes = $ip.GetAddressBytes()
    return (($bytes[0] -band 0xFE) -eq 0xFC)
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

function Add-ContextProperties {
    param([Parameter(ValueFromPipeline = $true)]$InputObject)
    process {
        $InputObject | Add-Member NoteProperty Hostname $Context.Hostname -Force -PassThru |
            Add-Member NoteProperty ScanId $Context.ScanId -Force -PassThru
    }
}

function Get-MasqueradeSignal {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    try { $name = [IO.Path]::GetFileName($Path).ToLowerInvariant() }
    catch { return $null }
    $masqueradeNames = @(
        'w0rdpad.exe', 'wordp4d.exe', 'svch0st.exe', 'svchosts.exe',
        'expl0rer.exe', 'winlog0n.exe', 'lsasss.exe', 'services1.exe',
        'serv1ces.exe', 'rundll332.exe', 'rundll32s.exe'
    )
    if ($name -in $masqueradeNames) { return 'system-name-masquerade' }
    return $null
}

function Get-SystemBinaryIdentity {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $fileName = ''
    try { $fileName = [IO.Path]::GetFileName($Path) } catch { return $null }
    $signature = Get-CachedSignature $Path
    $hash = $null
    $version = $null
    $expectedName = $null
    $signals = [System.Collections.Generic.List[string]]::new()
    $knownNames = @('wordpad.exe', 'svchost.exe', 'explorer.exe', 'winlogon.exe', 'lsass.exe', 'services.exe', 'rundll32.exe')
    $normalizedName = $fileName.ToLowerInvariant()
    $knownName = $normalizedName -in $knownNames
    if ($knownName) {
        $expectedName = $normalizedName
        # Windows paths are case-insensitive; casing alone is metadata, not a threat signal.
        $expectedPaths = switch ($normalizedName) {
            'wordpad.exe' { @((Join-Path ${env:ProgramFiles} 'Windows NT\Accessories\wordpad.exe'), (Join-Path $env:windir 'System32\wordpad.exe')) }
            'svchost.exe' { @((Join-Path $env:windir 'System32\svchost.exe'), (Join-Path $env:windir 'SysWOW64\svchost.exe')) }
            'explorer.exe' { @((Join-Path $env:windir 'explorer.exe')) }
            'winlogon.exe' { @((Join-Path $env:windir 'System32\winlogon.exe')) }
            'lsass.exe' { @((Join-Path $env:windir 'System32\lsass.exe')) }
            'services.exe' { @((Join-Path $env:windir 'System32\services.exe')) }
            'rundll32.exe' { @((Join-Path $env:windir 'System32\rundll32.exe'), (Join-Path $env:windir 'SysWOW64\rundll32.exe')) }
        }
        try { $canonicalPath = [IO.Path]::GetFullPath($Path) } catch { $canonicalPath = $Path }
        if ($expectedPaths -and (@($expectedPaths | ForEach-Object { $_.ToLowerInvariant() }) -notcontains $canonicalPath.ToLowerInvariant())) {
            $signals.Add('system-binary-unexpected-path')
        }
    }
    $masquerade = Get-MasqueradeSignal $Path
    if ($masquerade) { $signals.Add($masquerade) }
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        try { $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path) } catch { }
        if ($knownName -and $version -and $version.OriginalFilename -and
            $version.OriginalFilename -notmatch '(?i)\.mui$' -and
            [IO.Path]::GetFileName($version.OriginalFilename) -ine $expectedName) {
            $signals.Add('pe-original-filename-mismatch')
        }
        if ($knownName -and $signature.Status -ne 'Valid') { $signals.Add("signature-$($signature.Status)") }
        if ($knownName -and $signature.Signer -and $signature.Signer -notmatch '(?i)Microsoft') { $signals.Add('unexpected-signer') }
    }
    $risk = if ($signals -contains 'system-name-masquerade' -or $signals -contains 'pe-original-filename-mismatch' -or
        ($knownName -and $signature.Status -in @('NotSigned', 'NotFound', 'UnknownError'))) { 'High' } elseif ($signals.Count -gt 0) { 'Review' } else { 'Info' }
    [PSCustomObject]@{
        IdentityRisk = $risk; IdentitySignals = ($signals -join ','); ExpectedName = $expectedName
        FileName = $fileName; SignatureStatus = [string]$signature.Status; Signer = $signature.Signer
        SHA256 = $hash; CompanyName = if ($version) { $version.CompanyName } else { '' }
        OriginalFilename = if ($version) { $version.OriginalFilename } else { '' }
        ProductVersion = if ($version) { $version.ProductVersion } else { '' }
    }
}

function Get-PathRisk {
    param(
        [string]$Path,
        [string]$CommandLine = "",
        [hashtable]$ProcessMap = @{}
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $signals = [System.Collections.Generic.List[string]]::new()
    if ($Path -match '(?i)\\Temp(\\|$)|\\Users\\Public(\\|$)|\\ProgramData(\\|$)') {
        $signals.Add('user-writable-or-shared-path')
    }
    if ($CommandLine -match '(?i)(^|\s)(powershell(\.exe)?\s+.*(-enc|-e\b)|mshta(\.exe)?|rundll32(\.exe)?|regsvr32(\.exe)?|wscript(\.exe)?|cscript(\.exe)?)') {
        $signals.Add('suspicious-interpreter-or-argument')
    }
    $masquerade = Get-MasqueradeSignal $Path
    if ($masquerade) { $signals.Add($masquerade) }
    $identity = Get-SystemBinaryIdentity $Path
    if ($identity -and $identity.IdentitySignals) { $identity.IdentitySignals -split ',' | ForEach-Object { if ($_ -and $signals -notcontains $_) { $signals.Add($_) } } }
    if ($signals.Count -eq 0) { return $null }
    $signature = Get-CachedSignature $Path
    $hash = $null
    if ($signature.Status -ne 'Valid' -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Ignore).Hash
    }
    $risk = if (($identity -and $identity.IdentityRisk -eq 'High') -or
        ($signature.Status -eq 'NotSigned' -and $signals -contains 'user-writable-or-shared-path') -or
        $signals -contains 'system-name-masquerade') { 'High' } else { 'Review' }
    [PSCustomObject]@{
        Risk = $risk; Path = $Path; CommandLine = $CommandLine
        SignatureStatus = [string]$signature.Status
        Signer = $signature.Signer
        SHA256 = if ($identity -and $identity.SHA256) { $identity.SHA256 } else { $hash }
        Signals = ($signals -join ','); IdentityRisk = if ($identity) { $identity.IdentityRisk } else { 'NotApplicable' }
        IdentitySignals = if ($identity) { $identity.IdentitySignals } else { '' }
        FileName = if ($identity) { $identity.FileName } else { '' }; CompanyName = if ($identity) { $identity.CompanyName } else { '' }
        OriginalFilename = if ($identity) { $identity.OriginalFilename } else { '' }; ProductVersion = if ($identity) { $identity.ProductVersion } else { '' }
    }
}

$SigCache = @{}
function Get-CachedSignature {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [PSCustomObject]@{ Status = 'EmptyPath'; Signer = ''; PathExists = $false }
    }
    try { $key = [IO.Path]::GetFullPath($Path).ToLowerInvariant() }
    catch { return [PSCustomObject]@{ Status = 'InvalidPath'; Signer = ''; PathExists = $false } }
    if (-not (Test-Path -LiteralPath $key -PathType Leaf)) {
        return [PSCustomObject]@{ Status = 'NotFound'; Signer = ''; PathExists = $false }
    }
    if ($SigCache.ContainsKey($key)) { return $SigCache[$key] }
    try {
        $auth = Get-AuthenticodeSignature -LiteralPath $key -ErrorAction Stop
        $result = [PSCustomObject]@{
            Status = [string]$auth.Status
            Signer = if ($auth.SignerCertificate) { $auth.SignerCertificate.Subject } else { '' }
            PathExists = $true; Error = ''
        }
    } catch [System.UnauthorizedAccessException] {
        $result = [PSCustomObject]@{
            Status = 'AccessDenied'; Signer = ''; PathExists = $true
            Error = $_.Exception.Message
        }
    } catch {
        $result = [PSCustomObject]@{
            Status = 'UnknownError'; Signer = ''; PathExists = $true
            Error = $_.Exception.Message
        }
    }
    $SigCache[$key] = $result
    return $result
}

function Get-WebContentSignals {
    param([string]$Path, [int]$MaxBytes = 524288)
    $signals = @()
    $stream = $null
    $readStatus = 'OK'
    $readError = ''
    try {
        $stream = [IO.File]::OpenRead($Path)
        $length = $stream.Length
        $headBytes = [int][Math]::Min([int]($MaxBytes / 2), $length)
        $headBuffer = New-Object byte[] $headBytes
        $headRead = $stream.Read($headBuffer, 0, $headBytes)
        $text = [Text.Encoding]::UTF8.GetString($headBuffer, 0, $headRead)
        if ($length -gt $MaxBytes) {
            $tailBytes = [int][Math]::Min([int]($MaxBytes / 2), $length - $headRead)
            $stream.Seek(-$tailBytes, [IO.SeekOrigin]::End) | Out-Null
            $tailBuffer = New-Object byte[] $tailBytes
            $tailRead = $stream.Read($tailBuffer, 0, $tailBytes)
            $text += [Text.Encoding]::UTF8.GetString($tailBuffer, 0, $tailRead)
            $readStatus = 'HEAD_AND_TAIL'
        }
        $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant()
        $patterns = switch ($ext) {
            '.php' { '(?i)eval\s*\(|base64_decode\s*\(|assert\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|preg_replace\s*\(.*?/e' ; break }
            '.jsp' { '(?i)Runtime\.getRuntime\s*\(\)|ProcessBuilder|\.exec\s*\(' ; break }
            '.aspx' { '(?i)System\.Diagnostics\.Process|cmd\.exe|powershell|FromBase64String' ; break }
            '.asp' { '(?i)CreateObject\s*\(.*?Shell|WScript\.Shell|ExecuteGlobal|eval\s*\(' ; break }
            default { '(?i)cmd\.exe|powershell(?:\.exe)?|rundll32(?:\.exe)?|mshta(?:\.exe)?' }
        }
        foreach ($match in [regex]::Matches($text, $patterns)) {
            if ($signals -notcontains $match.Value) { $signals += $match.Value }
        }
    } catch {
        $readStatus = 'ERROR'
        $readError = $_.Exception.Message
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
    [PSCustomObject]@{ HasSuspiciousString = ($signals.Count -gt 0); SuspiciousStrings = ($signals -join ';'); ReadStatus = $readStatus; ReadError = $readError; MaxBytes = $MaxBytes }
}

function Export-ExcelCsv {
    param(
        [Parameter(ValueFromPipeline = $true)]$InputObject,
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$Headers = @()
    )
    begin { $rows = @() }
    process { if ($null -ne $InputObject) { $rows += $InputObject } }
    end {
        # Always write a UTF-8 BOM so Windows Excel recognizes Chinese text on double-click.
        if ($rows.Count -gt 0) {
            $csv = @($rows | ConvertTo-Csv -NoTypeInformation)
        } elseif ($Headers.Count -gt 0) {
            $csv = @('"' + ($Headers -join '","') + '"')
        } else {
            $csv = @('"NoData"')
        }
        [IO.File]::WriteAllLines($Path, [string[]]$csv, (New-Object Text.UTF8Encoding($true)))
    }
}

function Get-ScriptContentSignals {
    param([string]$Path, [int]$MaxBytes = 65536)
    $signals = @()
    if ([IO.Path]::GetExtension($Path).ToLowerInvariant() -eq '.exe') {
        return [PSCustomObject]@{ HasSuspiciousString = $false; SuspiciousStrings = ''; ReadStatus = 'SKIPPED_BINARY'; ReadError = '' }
    }
    $stream = $null
    $readStatus = 'OK'
    $readError = ''
    try {
        $stream = [IO.File]::OpenRead($Path)
        $buffer = New-Object byte[] $MaxBytes
        $read = $stream.Read($buffer, 0, $MaxBytes)
        $text = [Text.Encoding]::UTF8.GetString($buffer, 0, $read)
        $pattern = '(?i)powershell(?:\.exe)?|-enc\b|FromBase64String|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|curl(?:\.exe)?|wget(?:\.exe)?|Invoke-WebRequest|Start-BitsTransfer|\\\\[\w.-]+\\'
        foreach ($match in [regex]::Matches($text, $pattern)) {
            if ($signals -notcontains $match.Value) { $signals += $match.Value }
        }
    } catch {
        $readStatus = 'ERROR'
        $readError = $_.Exception.Message
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
    [PSCustomObject]@{
        HasSuspiciousString = ($signals.Count -gt 0)
        SuspiciousStrings = ($signals -join ';')
        ReadStatus = $readStatus
        ReadError = $readError
    }
}

function Get-PolicyScriptRecord {
    param([System.IO.FileInfo]$File, [string]$Scope, [string]$ScriptType, [string]$Parameters = '')
    $hash = Get-FileHash $File.FullName -Algorithm SHA256 -ErrorAction Ignore
    $sig = Get-CachedSignature $File.FullName
    if ($File.Extension.ToLowerInvariant() -in @('.bat', '.cmd', '.ps1', '.vbs', '.js', '.wsf')) {
        $signatureStatus = 'NotApplicable'
    } else {
        $signatureStatus = [string]$sig.Status
    }
    $signals = Get-ScriptContentSignals $File.FullName
    $parameterRisk = Get-PathRisk -Path $File.FullName -CommandLine "$($File.FullName) $Parameters" -ProcessMap $ProcessMap
    $risk = if (($signals.HasSuspiciousString -and $signatureStatus -ne 'Valid') -or ($parameterRisk -and $parameterRisk.Risk -eq 'High')) { 'High' } else { 'Review' }
    [PSCustomObject]@{
        Scope = $Scope; ScriptType = $ScriptType; ScriptPath = $File.FullName
        Parameters = $Parameters; CreationTimeUtc = $File.CreationTimeUtc
        LastWriteTimeUtc = $File.LastWriteTimeUtc; SHA256 = $hash.Hash
        SignatureStatus = $signatureStatus; HasSuspiciousString = $signals.HasSuspiciousString
        SuspiciousStrings = $signals.SuspiciousStrings; ReadStatus = $signals.ReadStatus
        ReadError = $signals.ReadError; Risk = $risk
        ParameterRiskSignals = if ($parameterRisk) { $parameterRisk.Signals } else { '' }
    }
}

function Get-ExecutablePathFromCommandLine {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    if ($CommandLine -match '^\s*"([^"]+\.exe)"') { return $matches[1] }
    if ($CommandLine -match '^\s*(.+?\.(?:exe|com|bat|cmd|sys))(?=\s|$)') { return $matches[1].Trim().Trim('"') }
    if ($CommandLine -match '^\s*"([^"]+)"') { return $matches[1] }
    return (($CommandLine -split '\s+', 2)[0])
}

function Get-CustomerAction {
    param($Finding)
    $action = [ordered]@{
        Priority = 'Informational'
        CustomerAction = '保留报告，按需交由技术支持核实。'
        DoNotDo = '不要仅凭本报告删除文件、服务、计划任务、账号或注册表项。'
        TechnicianAction = '结合报告明细、业务基线和安全日志复核。'
        EvidenceFiles = 'high_risk_findings.csv'
    }
    if ($Finding.Risk -eq 'High') {
        $action.Priority = 'Urgent'
        $action.CustomerAction = '立即断开该主机与互联网和非必要内网的连接，保留电源，不要重启或删除文件，并联系技术支持。'
        $action.TechnicianAction = '先保存哈希、命令行、父进程和相关日志；确认恶意后按变更流程隔离样本并清除对应持久化项。'
    }
    switch ($Finding.Category) {
        'Process' {
            $action.EvidenceFiles = 'process_risk.csv, network_connections.csv'
            $action.TechnicianAction = '确认进程路径、SHA-256、父进程和网络连接；确认恶意后终止进程、隔离样本，并清除启动来源。'
        }
        'Service' {
            $action.EvidenceFiles = 'service_risk.csv, service_install_events.csv'
            $action.TechnicianAction = '确认服务业务归属和服务安装事件；确认恶意后停止并禁用服务，保存服务注册表配置后删除服务和关联样本。'
        }
        'ScheduledTask' {
            $action.EvidenceFiles = 'scheduled_task_risk.csv, all_scheduled_tasks.csv'
            $action.TechnicianAction = '核对任务来源、执行目标和参数；确认恶意后先导出任务 XML，再禁用并删除任务和关联样本。'
        }
        'Defender' {
            $action.EvidenceFiles = 'defender_preferences.txt, high_risk_findings.csv'
            $action.CustomerAction = '不要自行卸载安全软件；立即联系安全或运维人员确认是否有受管安全产品或企业策略。'
            $action.TechnicianAction = '确认第三方防护和策略来源；未经授权不要修改受管策略。确认异常后恢复实时防护并移除不合理排除项。'
        }
        'RDP' {
            $action.EvidenceFiles = 'rdp_activity.csv, rdp_logon_events.csv, rdp_security_events.txt'
            $action.CustomerAction = '立即确认该外部地址是否为授权运维来源；不确认时断开外网 RDP 访问并联系技术支持。'
            $action.TechnicianAction = '按 IP 关联 4624/4625/4778/4779 日志；确认未授权后终止会话、修改相关凭据并限制 RDP 来源。'
        }
        'Authentication' {
            $action.EvidenceFiles = 'advanced_registry.csv'
            $action.TechnicianAction = '确认自动登录是否为业务要求；非业务要求时按变更流程关闭自动登录并轮换相关账户凭据。'
        }
        'GroupPolicy' {
            $action.EvidenceFiles = 'group_policy_scripts.csv, gpresult.html, group_policy_script_registry.csv'
            $action.TechnicianAction = '确认脚本是否被策略引用及策略来源；确认恶意后从正确的本地或域策略源移除，避免仅删除本地副本后被重新下发。'
        }
        'User' {
            $action.EvidenceFiles = 'user_risk.csv, local_users.csv, local_group_members.csv'
            $action.TechnicianAction = '确认账户是否为业务、运维或域同步账户；确认未授权后先禁用账户，再复查登录日志、管理员组和远程桌面用户组成员关系。'
        }
        'ADS' {
            $action.EvidenceFiles = 'scan_check_status.csv'
            $action.CustomerAction = '这是检查覆盖缺口，不是发现恶意文件；无需删除任何文件。请保留报告并由技术支持在支持 ADS 的环境补充检查。'
        }
        'BITS' {
            $action.EvidenceFiles = 'scan_check_status.csv'
            $action.CustomerAction = '这是检查覆盖缺口，不是发现恶意任务；无需删除任何文件。请保留报告并由技术支持补充检查。'
        }
    }
    [PSCustomObject]$action
}

function Expand-TaskValue {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    try { return [Environment]::ExpandEnvironmentVariables($Value) } catch { return $Value }
}

function Normalize-TaskPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    try {
        $expanded = Expand-TaskValue $Path
        return ([IO.Path]::GetFullPath($expanded.Trim().Trim('"'))).TrimEnd('\').ToLowerInvariant()
    } catch { return $Path.Trim().Trim('"').TrimEnd('\').ToLowerInvariant() }
}

function Get-Rundll32Target {
    param([string]$Arguments)
    $expanded = Expand-TaskValue $Arguments
    if ([string]::IsNullOrWhiteSpace($expanded)) { return [PSCustomObject]@{ Path = ''; Status = 'Empty' } }
    $match = [regex]::Match($expanded, '^	?\s*"([^"]+\.dll)"|^\s*([^\s,]+\.dll)', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $dll = if ($match.Groups[1].Success) { $match.Groups[1].Value } elseif ($match.Groups[2].Success) { $match.Groups[2].Value } else { '' }
    if (-not $dll) { return [PSCustomObject]@{ Path = ''; Status = 'Unparsed' } }
    if ([IO.Path]::IsPathRooted($dll)) {
        return [PSCustomObject]@{ Path = $dll; Status = if (Test-Path -LiteralPath $dll -PathType Leaf) { 'OK' } else { 'NotFound' } }
    }
    foreach ($directory in @((Join-Path $env:windir 'System32'), (Join-Path $env:windir 'SysWOW64'))) {
        $candidate = Join-Path $directory $dll
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return [PSCustomObject]@{ Path = $candidate; Status = 'ResolvedSystemPath' }
        }
    }
    return [PSCustomObject]@{ Path = $dll; Status = 'NotFound' }
}

function Get-TaskClassification {
    param($Task, $Target, [string]$Arguments, $Risk, $DllTarget)
    $taskPath = [string]$Task.TaskPath
    $targetPath = Normalize-TaskPath $Target.Path
    $windir = Normalize-TaskPath $env:windir
    $isWindowsTask = $taskPath -match '(?i)^\\Microsoft\\Windows\\'
    $isDefenderTask = $taskPath -match '(?i)\\Microsoft\\Windows\\Windows Defender\\'
    $isSystemTarget = $targetPath -like "$windir\system32\*" -or $targetPath -like "$windir\syswow64\*"
    $isDefenderTarget = $targetPath -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\'
    $signals = @()
    if ($Risk) { $signals = @($Risk.Signals -split ',' | Where-Object { $_ -and $_ -notin @('suspicious-interpreter-or-argument') }) }
    $targetName = try { [IO.Path]::GetFileName([string]$Target.Path) } catch { '' }
    $isPowerShellTarget = $targetName -match '^(?i)(?:powershell|pwsh)\.exe$'
    $highRiskArguments = @(
        if ($isPowerShellTarget) {
            [regex]::Matches([string]$Arguments, '(?i)(?:^|\s)(?:-e(?:nc(?:odedcommand)?)?|/e(?:nc(?:odedcommand)?)?)\b') | ForEach-Object { $_.Value }
        }
        [regex]::Matches([string]$Arguments, '(?i)FromBase64String|Invoke-WebRequest|Start-BitsTransfer|DownloadString|DownloadFile|IEX\b|Invoke-Expression') | ForEach-Object { $_.Value }
    ) | Select-Object -Unique
    if ($highRiskArguments.Count -gt 0) { $signals += 'high-risk-task-arguments' }
    if ($isDefenderTask -and $isDefenderTarget -and $Risk -and $Risk.SignatureStatus -eq 'Valid') {
        $signals = @($signals | Where-Object { $_ -ne 'user-writable-or-shared-path' })
    }
    if ($DllTarget -and $DllTarget.Path) {
        $dllPath = Normalize-TaskPath $DllTarget.Path
        $dllSystem = $dllPath -like "$windir\system32\*" -or $dllPath -like "$windir\syswow64\*"
        if (-not $dllSystem) { $signals += 'rundll32-dll-nonstandard-path' }
        if ($DllTarget.Status -eq 'NotFound') { $signals += 'rundll32-dll-not-found' }
        if ($dllSystem -and $DllTarget.Status -in @('OK', 'ResolvedSystemPath')) { $signals = @($signals | Where-Object { $_ -notlike 'rundll32-dll-*' }) }
    }
    $trustedWindowsTask = $isWindowsTask -and $isSystemTarget -and
        (-not $DllTarget -or $DllTarget.Status -in @('NotApplicable', 'Empty', 'Unparsed', 'OK', 'ResolvedSystemPath'))
    $highSignals = @($signals | Where-Object { $_ -in @('system-name-masquerade', 'user-writable-or-shared-path', 'system-binary-unexpected-path', 'pe-original-filename-mismatch', 'rundll32-dll-nonstandard-path', 'rundll32-dll-not-found', 'high-risk-task-arguments') })
    if ($isDefenderTask -and $isDefenderTarget -and $Risk -and $Risk.SignatureStatus -eq 'Valid' -and $signals.Count -eq 0) {
        return [PSCustomObject]@{ Classification = 'KnownDefender'; Signals = 'known-defender-task' }
    }
    if ($highSignals.Count -gt 0 -or ($Risk -and $Risk.Risk -eq 'High' -and -not $trustedWindowsTask)) {
        $classification = if ($highSignals -contains 'high-risk-task-arguments' -or ($Risk -and $Risk.Risk -eq 'High')) { 'High' } else { 'Review' }
        return [PSCustomObject]@{ Classification = $classification; Signals = ($signals -join ',') }
    }
    if ($isDefenderTask -and ($isSystemTarget -or $isDefenderTarget)) { return [PSCustomObject]@{ Classification = 'KnownDefender'; Signals = 'known-defender-task' } }
    if ($trustedWindowsTask) { return [PSCustomObject]@{ Classification = 'KnownSystem'; Signals = 'known-windows-task' } }
    return [PSCustomObject]@{ Classification = 'Info'; Signals = '' }
}

function Get-SafeTaskTarget {
    param([string]$Execute)
    $raw = [string]$Execute
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return [PSCustomObject]@{ Raw = $raw; Path = ''; Status = 'Empty' }
    }
    try {
        $expanded = Expand-TaskValue $raw
        $path = Expand-TaskValue (Get-ExecutablePathFromCommandLine $expanded)
        if ([string]::IsNullOrWhiteSpace($path)) {
            return [PSCustomObject]@{ Raw = $raw; Path = ''; Status = 'Unparsed' }
        }
        return [PSCustomObject]@{
            Raw = $raw; Expanded = $expanded; Path = $path
            Status = if (Test-Path -LiteralPath $path -PathType Leaf) { 'OK' } else { 'NotFound' }
        }
    } catch {
        return [PSCustomObject]@{ Raw = $raw; Path = ''; Status = 'InvalidPath' }
    }
}

$ProcessMap = @{}
$ProcessQueryError = ''
try {
    Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
        $ProcessMap[[int]$_.ProcessId] = $_
    }
} catch {
    $ProcessQueryError = $_.Exception.Message
}

function Invoke-WmiSubscriptionQuery {
    param([string]$ClassName, [int]$TimeoutSeconds = $WmiSubscriptionTimeoutSeconds)
    $job = Start-Job -ScriptBlock {
        param($Class)
        Get-CimInstance -Namespace 'root\Subscription' -Class $Class -ErrorAction Stop
    } -ArgumentList $ClassName
    if (-not (Wait-Job $job -Timeout $TimeoutSeconds)) {
        Stop-Job $job -ErrorAction Ignore
        Remove-Job $job -Force -ErrorAction Ignore
        return [PSCustomObject]@{ Status = 'TIMEOUT'; Data = @(); Error = "WMI $ClassName query timed out" }
    }
    try {
        $data = @(Receive-Job $job -ErrorAction Stop)
        [PSCustomObject]@{ Status = 'PASS'; Data = $data; Error = $null }
    } catch {
        [PSCustomObject]@{ Status = 'ERROR'; Data = @(); Error = $_.Exception.Message }
    } finally {
        Remove-Job $job -Force -ErrorAction Ignore
    }
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "   Windows 木马持久化快速初筛与现场线索采集脚本 v4.1.1   " -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "开始时间: $(Get-Date)" -ForegroundColor Gray
Write-Host ""

# ---------- 1. 扫描进程路径（风险评估） ----------
Write-Host "[1] 扫描运行进程路径并核验签名、哈希、父进程和命令行..." -ForegroundColor Yellow
$ProcResults = foreach ($p in $ProcessMap.Values) {
    $parent = $ProcessMap[[int]$p.ParentProcessId]
    $item = Get-PathRisk -Path $p.ExecutablePath -CommandLine $p.CommandLine -ProcessMap $ProcessMap
    if ($item) {
        $isKnownDefenderProcess = ($p.Name -in @('MpCmdRun.exe', 'MsMpEng.exe', 'NisSrv.exe', 'MpDefenderCoreService.exe') -and
            $p.ExecutablePath -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\' -and
            $item.SignatureStatus -eq 'Valid' -and $item.Signer -match '(?i)Microsoft')
        if ($isKnownDefenderProcess) {
            $item.Risk = 'KnownSystem'
            $item.Signals = 'known-microsoft-defender-component'
        }
        $item | Add-Member NoteProperty PID $p.ProcessId -PassThru |
            Add-Member NoteProperty ProcessName $p.Name -PassThru |
            Add-Member NoteProperty ParentProcess "$($parent.Name) ($($parent.ProcessId))" -PassThru
    }
}
if ($ProcResults) {
    $ProcResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\process_risk.csv"
    $ProcResults | Where-Object { $_.Risk -in @('High', 'Review') } | Format-Table Risk, PID, ProcessName, SignatureStatus, Path -AutoSize
    $ProcResults | Where-Object { $_.Risk -in @('High', 'Review') } | ForEach-Object {
        $title = if ($_.Risk -eq 'High') { "高风险进程 $($_.ProcessName)" } else { "进程需核实 $($_.ProcessName)" }
        Add-Finding $_.Risk 'Process' $title "$($_.Path); PID=$($_.PID); Signals=$($_.Signals); Identity=$($_.IdentityRisk); OriginalFilename=$($_.OriginalFilename); CompanyName=$($_.CompanyName); SHA256=$($_.SHA256)"
    }
} elseif ($ProcessQueryError) {
    Write-Host "  [INCOMPLETE] 进程查询失败：$ProcessQueryError" -ForegroundColor Yellow
} else { Write-Host "  本项未命中当前风险规则；不代表无恶意进程。" -ForegroundColor Green }
Add-CheckStatus 'Process' '运行进程' $(if ($ProcessQueryError) { 'INCOMPLETE' } elseif (@($ProcResults | Where-Object { $_.Risk -in @('High', 'Review') }).Count -gt 0) { 'FINDING' } else { 'PASS' }) $ProcessMap.Count $(if ($ProcessQueryError) { 1 } else { 0 }) 'process_risk.csv' $ProcessQueryError
Write-Host ""

# ---------- 2. 扫描计划任务（分类、参数和目标身份） ----------
Write-Host "[2] 扫描计划任务并区分系统任务与风险任务..." -ForegroundColor Yellow
$TaskResults = @()
$AllTaskResults = @()
$TaskErrors = @()
$TaskQueryError = ''
try { $ScheduledTasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { $ScheduledTasks = @(); $TaskQueryError = $_.Exception.Message }
$ScheduledTasks | ForEach-Object {
    $t = $_
    try {
        if ($_.Actions) {
            $_.Actions | ForEach-Object {
                try {
            $Execute = $_.Execute
            $Args = $_.Arguments
            $target = Get-SafeTaskTarget $Execute
            $expandedCommand = "$(Expand-TaskValue $Execute) $(Expand-TaskValue $Args)".Trim()
            $risk = Get-PathRisk -Path $target.Path -CommandLine $expandedCommand -ProcessMap $ProcessMap
            $dllTarget = if ($target.Path -match '(?i)\\rundll32\.exe$') { Get-Rundll32Target $Args } else { $null }
            $classification = Get-TaskClassification $t $target $Args $risk $dllTarget
            $targetExists = ($target.Status -eq 'OK')
            $taskRecord = [PSCustomObject]@{
                TaskName = $t.TaskName; TaskPath = $t.TaskPath; RawExecute = $Execute
                ExpandedExecute = $target.Expanded; ParsedExecutable = $target.Path; Arguments = $Args; PathParseStatus = $target.Status
                DllPath = if ($dllTarget) { $dllTarget.Path } else { '' }; DllStatus = if ($dllTarget) { $dllTarget.Status } else { 'NotApplicable' }
                UserId = $t.Principal.UserId; RunLevel = $t.Principal.RunLevel
                Triggers = Convert-TaskTriggersToText $t.Triggers
                TargetExists = $targetExists
                TaskClassification = $classification.Classification
                Risk = $classification.Classification
                RiskReasons = $classification.Signals
                SignatureStatus = if ($risk) { $risk.SignatureStatus } else { '' }
                IdentityRisk = if ($risk) { $risk.IdentityRisk } else { 'NotChecked' }
                IdentitySignals = if ($risk) { $risk.IdentitySignals } else { '' }
                FileName = if ($risk) { $risk.FileName } else { '' }
                CompanyName = if ($risk) { $risk.CompanyName } else { '' }
                OriginalFilename = if ($risk) { $risk.OriginalFilename } else { '' }
                ProductVersion = if ($risk) { $risk.ProductVersion } else { '' }
            }
            $AllTaskResults += $taskRecord
            if ($classification.Classification -in @('High', 'Review')) {
                $TaskResults += $taskRecord
            }
                } catch {
                    $TaskErrors += [PSCustomObject]@{ TaskName = $t.TaskName; TaskPath = $t.TaskPath; Status = 'ERROR'; Error = $_.Exception.Message }
                }
        }
        } else {
        $AllTaskResults += [PSCustomObject]@{
            TaskName = $t.TaskName; TaskPath = $t.TaskPath; RawExecute = ''
            ParsedExecutable = ''; Arguments = ''; PathParseStatus = 'NoActions'
            UserId = $t.Principal.UserId; RunLevel = $t.Principal.RunLevel
            Triggers = Convert-TaskTriggersToText $t.Triggers
            TargetExists = $false; TaskClassification = 'Info'; Risk = 'Info'; RiskReasons = 'no-actions-exposed'
            ExpandedExecute = ''; DllPath = ''; DllStatus = 'NotApplicable'
            IdentityRisk = 'NotChecked'; IdentitySignals = ''; FileName = ''; CompanyName = ''; OriginalFilename = ''; ProductVersion = ''
            SignatureStatus = ''
        }
        }
    } catch {
        $TaskErrors += [PSCustomObject]@{ TaskName = $t.TaskName; TaskPath = $t.TaskPath; Status = 'ERROR'; Error = $_.Exception.Message }
    }
}
if ($AllTaskResults) {
    $AllTaskResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\all_scheduled_tasks.csv"
    $UniqueTaskCount = @($AllTaskResults | Group-Object TaskPath, TaskName).Count
    Write-Host "  独立任务: $UniqueTaskCount; 动作记录: $($AllTaskResults.Count); KnownSystem=$(@($AllTaskResults | Where-Object TaskClassification -eq 'KnownSystem').Count); KnownDefender=$(@($AllTaskResults | Where-Object TaskClassification -eq 'KnownDefender').Count); Review=$(@($AllTaskResults | Where-Object TaskClassification -eq 'Review').Count); High=$(@($AllTaskResults | Where-Object TaskClassification -eq 'High').Count)" -ForegroundColor Gray
}
if ($TaskResults) {
    $TaskResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\scheduled_task_risk.csv"
    $TaskResults | Format-Table TaskClassification, TaskName, TaskPath, ExpandedExecute, DllPath, RiskReasons -AutoSize
    $TaskResults | ForEach-Object {
        Add-Finding $_.Risk 'ScheduledTask' "计划任务需核实 $($_.TaskName)" "TaskPath=$($_.TaskPath); Execute=$($_.ExpandedExecute); Arguments=$($_.Arguments); DllPath=$($_.DllPath); Signals=$($_.RiskReasons)"
    }
}
else { Write-Host "  本项未命中高风险路径或参数（不代表无恶意任务）。" -ForegroundColor Green }
if ($TaskQueryError) {
    Add-CheckStatus 'ScheduledTask' '计划任务' 'INCOMPLETE' 0 1 'all_scheduled_tasks.csv' $TaskQueryError
} elseif ($TaskErrors) {
    $TaskErrors | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\scheduled_task_errors.csv"
    Add-CheckStatus 'ScheduledTask' '计划任务' 'INCOMPLETE' $AllTaskResults.Count $TaskErrors.Count 'all_scheduled_tasks.csv' '部分任务读取失败'
} else {
    Add-CheckStatus 'ScheduledTask' '计划任务' $(if ($TaskResults) { 'FINDING' } else { 'PASS' }) $AllTaskResults.Count 0 'all_scheduled_tasks.csv'
}
Write-Host ""

# ---------- 3. 扫描系统服务 ----------
Write-Host "[3] 扫描系统服务中的高危路径 (含命令行参数)..." -ForegroundColor Yellow
$ServiceQueryError = ''
$SvcResult = @()
try { $SvcResult = @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
    $service = $_
    $servicePath = Get-ExecutablePathFromCommandLine $service.PathName
    $risk = Get-PathRisk -Path $servicePath -CommandLine $service.PathName -ProcessMap $ProcessMap
    $isKnownDefender = ($service.Name -in @('WinDefend', 'WdNisSvc', 'MDCoreSvc') -and
        $servicePath -match '(?i)\\Windows Defender\\platform\\' -and
        $risk.SignatureStatus -eq 'Valid')
    $isCriticalServiceRisk = ($service.Name -notin @('WinDefend', 'WdNisSvc', 'MDCoreSvc') -and
        $servicePath -match '(?i)\\(Temp|Users\\[^\\]+\\AppData|Users\\Public|ProgramData)(\\|$)' -and
        $service.StartName -match '(?i)LocalSystem|LocalSystem$' -and
        $risk.SignatureStatus -in @('NotFound', 'NotSigned', 'UnknownError'))
    if ($isKnownDefender) {
        $risk.Risk = 'KnownSystem'
        $risk.Signals = 'known-microsoft-defender-component'
    }
    if ($isCriticalServiceRisk) {
        $risk.Risk = 'High'
        $risk.Signals = ($risk.Signals + ',critical-service-combination').Trim(',')
    }
    if ($risk) {
        $risk | Add-Member NoteProperty ServiceName $service.Name -PassThru |
            Add-Member NoteProperty DisplayName $service.DisplayName -PassThru |
            Add-Member NoteProperty State $service.State -PassThru |
            Add-Member NoteProperty StartMode $service.StartMode -PassThru |
            Add-Member NoteProperty StartName $service.StartName -PassThru |
            Add-Member NoteProperty ProcessId $service.ProcessId -PassThru |
            Add-Member NoteProperty RawPathName $service.PathName -PassThru |
            Add-Member NoteProperty PathParseStatus $(if ($servicePath) { 'OK' } else { 'Failed' }) -PassThru
    }
}) } catch { $ServiceQueryError = $_.Exception.Message }
if ($SvcResult) {
    $SvcResult | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\service_risk.csv"
    $SvcResult | Format-Table Risk, ServiceName, State, StartName, SignatureStatus, Path -AutoSize
    $SvcResult | Where-Object { $_.Risk -in @('High', 'Review') -or $_.PathParseStatus -eq 'Failed' } | ForEach-Object {
        $isCriticalServiceRisk = ($_.ServiceName -notin @('WinDefend', 'WdNisSvc') -and
            $_.Path -match '(?i)\\(Temp|Users\\[^\\]+\\AppData|Users\\Public|ProgramData)(\\|$)' -and
            $_.StartName -match '(?i)LocalSystem|LocalSystem$' -and
            $_.SignatureStatus -in @('NotFound', 'NotSigned', 'UnknownError'))
        $level = if ($_.Risk -eq 'High' -or $_.PathParseStatus -eq 'Failed' -or $isCriticalServiceRisk) { 'High' } else { 'Review' }
        Add-Finding $level 'Service' "需重点核实服务 $($_.ServiceName)" "Path=$($_.Path); RawPathName=$($_.RawPathName); StartName=$($_.StartName); Identity=$($_.IdentityRisk); OriginalFilename=$($_.OriginalFilename); CompanyName=$($_.CompanyName); SHA256=$($_.SHA256)"
    }
} else {
    Write-Host "  本项未命中高风险路径（不代表无恶意服务）。" -ForegroundColor Green
}
$ServiceInstallError = ''
try {
    $ServiceInstallEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = (Get-Date).AddDays(-7) } -ErrorAction Stop)
} catch {
    $ServiceInstallEvents = @()
    $ServiceInstallError = $_.Exception.Message
}
$ServiceInstallResults = foreach ($event in $ServiceInstallEvents) {
    $data = Get-EventDataMap $event
    [PSCustomObject]@{
        TimeCreated = $event.TimeCreated; EventId = $event.Id
        ServiceName = $data.ServiceName; ImagePath = $data.ImagePath
        ServiceType = $data.ServiceType; StartType = $data.StartType
        AccountName = $data.AccountName; Message = $event.Message
    }
}
if ($ServiceInstallResults) {
    $ServiceInstallResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\service_install_events.csv"
} else {
    Write-Host "  最近 7 天未取得服务安装事件 7045，可能无记录或权限不足。" -ForegroundColor Gray
}
$ServiceRiskCount = @($SvcResult | Where-Object { $_.Risk -in @('High', 'Review') -or $_.PathParseStatus -eq 'Failed' }).Count
Add-CheckStatus 'Service' '系统服务' $(if ($ServiceQueryError) { 'INCOMPLETE' } elseif ($ServiceRiskCount -gt 0) { 'FINDING' } else { 'PASS' }) @($SvcResult).Count $(if ($ServiceQueryError) { 1 } else { 0 }) 'service_risk.csv' $ServiceQueryError
Add-CheckStatus 'ServiceInstallEvents' '服务安装事件' $(if ($ServiceInstallError) { 'INCOMPLETE' } else { 'PASS' }) @($ServiceInstallResults).Count $(if ($ServiceInstallError) { 1 } else { 0 }) 'service_install_events.csv' $(if ($ServiceInstallError) { $ServiceInstallError } else { '' })
Write-Host ""

# ---------- 4. 扫描注册表 Run 项 ----------
Write-Host "[4] 扫描注册表 Run 启动项..." -ForegroundColor Yellow
$RunPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
$RegFound = $false
$RegResults = @()
$RunErrors = @()
$ExcludedRegProperties = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
foreach ($p in $RunPaths) {
    $props = $null
    try { if (Test-Path -LiteralPath $p) { $props = Get-ItemProperty -LiteralPath $p -ErrorAction Stop } }
    catch { $RunErrors += "$p：$($_.Exception.Message)" }
    if ($props) {
        $props.PSObject.Properties | Where-Object { $_.Name -notin $ExcludedRegProperties } | ForEach-Object {
            if ($_.Value -is [string] -and ($_.Value -match '(?i)\\Temp(\\|$)|\\Users\\Public(\\|$)|\\ProgramData(\\|$)|powershell|mshta|rundll32|regsvr32')) {
                $data = $_.Value
                $path = if ($data -match '^(?:"([^"]+)"|([^\s]+))') { if ($matches[1]) { $matches[1] } else { $matches[2] } } else { $null }
                $RegResults += [PSCustomObject]@{
                    RegistryPath = $p; ValueName = $_.Name; ValueData = $data
                    ExecutablePath = $path
                    SignatureStatus = if ($path) { [string](Get-CachedSignature $path).Status } else { '' }
                }
                $RegFound = $true
            }
        }
    }
}
if ($RegResults) {
    $RegResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\registry_run_risk.csv"
    $RegResults | Format-Table RegistryPath, ValueName, SignatureStatus, ValueData -AutoSize
    $RegResults | ForEach-Object { Add-Finding 'Review' 'RegistryRun' "Run 启动项需核实 $($_.ValueName)" "RegistryPath=$($_.RegistryPath); ValueData=$($_.ValueData); SignatureStatus=$($_.SignatureStatus)" }
} else { Write-Host "  本项未命中高风险 Run 值（不代表无其他注册表持久化）。" -ForegroundColor Green }
Add-CheckStatus 'RegistryRun' 'Run 和 RunOnce 注册表' $(if ($RunErrors.Count -gt 0) { 'INCOMPLETE' } elseif ($RegResults.Count -gt 0) { 'FINDING' } else { 'PASS' }) $RegResults.Count $RunErrors.Count 'registry_run_risk.csv' ($RunErrors -join ' | ')
Write-Host ""

# ---------- 5. 检查启动文件夹（区分 LNK 和可执行文件） ----------
Write-Host "[5] 检查公共及用户启动文件夹..." -ForegroundColor Yellow
$StartupDirs = @(
    "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
)
# 从 ProfileList 读取实际用户 Profile，避免遍历 C:\Users 下的临时目录和无效目录。
$ProfilePaths = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*" -ErrorAction Ignore |
    Where-Object { $_.ProfileImagePath } | Select-Object -ExpandProperty ProfileImagePath
$StartupDirs += $ProfilePaths | ForEach-Object {
    Join-Path $_ "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
}
$StartupDirs = $StartupDirs | Select-Object -Unique
$StartupFound = $false
$StartupResults = @()
$StartupErrors = @()
foreach ($dir in $StartupDirs) {
    if (Test-Path $dir) {
        $startupItems = @()
        try { $startupItems = @(Get-ChildItem -LiteralPath $dir -ErrorAction Stop) }
        catch { $StartupErrors += "$dir：$($_.Exception.Message)" }
        $startupItems | ForEach-Object {
            $item = $_
            $targetPath = $item.FullName
            $arguments = ''
            $lnkDescription = ''
            if ($item.Extension -ieq '.lnk') {
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    $shortcut = $shell.CreateShortcut($item.FullName)
                    $targetPath = $shortcut.TargetPath
                    $arguments = $shortcut.Arguments
                    $lnkDescription = $shortcut.Description
                    [Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut) | Out-Null
                    [Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null
                } catch {
                    $lnkDescription = "LNK解析失败: $($_.Exception.Message)"
                }
            }
            $risk = Get-PathRisk -Path $targetPath -CommandLine "$targetPath $arguments" -ProcessMap $ProcessMap
            if ($risk -or $item.Extension -match "\.(exe|bat|ps1|vbs|cmd|lnk)$") {
                $readStatus = 'OK'
                $readError = ''
                try {
                    if (-not (Test-Path -LiteralPath $item.FullName -PathType Leaf)) { throw '源文件不存在' }
                    if ($item.Extension -match '(?i)\.(bat|cmd|ps1|vbs)$') { [void](Get-Content -LiteralPath $item.FullName -TotalCount 1 -ErrorAction Stop) }
                } catch { $readStatus = 'ERROR'; $readError = $_.Exception.Message }
                $StartupResults += [PSCustomObject]@{
                    FullName = $item.FullName; Extension = $item.Extension
                    ItemType = if ($item.Extension -ieq '.lnk') { 'Shortcut' } elseif ($item.Extension -match '(?i)\.(exe)$') { 'Executable' } elseif ($item.Extension -match '(?i)\.(bat|cmd|ps1|vbs)$') { 'Script' } else { 'Other' }
                    TargetPath = $targetPath; Arguments = $arguments
                    TargetType = if ($targetPath -and ($targetPath -ieq $item.FullName)) { 'Self' } elseif ($targetPath) { 'External' } else { 'Unknown' }
                    IsSelfReference = [bool]($targetPath -and ($targetPath -ieq $item.FullName))
                    SHA256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                    ReadStatus = $readStatus; ReadError = $readError
                    Description = $lnkDescription
                    Risk = if ($risk) { $risk.Risk } elseif ($item.Extension -ieq '.lnk' -or $readStatus -eq 'ERROR') { 'Review' } else { 'Review' }
                    SignatureStatus = if ($risk) { $risk.SignatureStatus } elseif ($item.Extension -match '(?i)\.exe$') { [string](Get-CachedSignature $item.FullName).Status } else { 'NotApplicable' }
                    IdentityRisk = if ($risk) { $risk.IdentityRisk } else { 'NotChecked' }
                    IdentitySignals = if ($risk) { $risk.IdentitySignals } else { '' }
                    OriginalFilename = if ($risk) { $risk.OriginalFilename } else { '' }
                    CompanyName = if ($risk) { $risk.CompanyName } else { '' }
                }
                if ($risk) { Write-Host "  ! $($risk.Risk) 启动项: $($item.FullName) -> $targetPath $arguments" -ForegroundColor Red }
                else { Write-Host "  ? 启动项请核实: $($item.FullName) -> $targetPath $arguments" -ForegroundColor Yellow }
                $StartupFound = $true
            }
        }
    }
}
if ($StartupResults) {
    $StartupResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\startup_items.csv"
    $StartupResults | ForEach-Object { Add-Finding 'Review' 'Startup' "启动目录项目需核实 $($_.FullName)" "TargetPath=$($_.TargetPath); Arguments=$($_.Arguments); Risk=$($_.Risk); SignatureStatus=$($_.SignatureStatus)" }
}
if (-not $StartupFound) { Write-Host "  本项未发现目标扩展名文件。" -ForegroundColor Green }
Add-CheckStatus 'Startup' '启动目录' $(if ($StartupErrors.Count -gt 0) { 'INCOMPLETE' } elseif ($StartupResults.Count -gt 0) { 'FINDING' } else { 'PASS' }) $StartupResults.Count $StartupErrors.Count 'startup_items.csv' ($StartupErrors -join ' | ')
Write-Host ""

# ---------- 6. 检查管理员组 ----------
Write-Host "[6] 检查管理员组成员..." -ForegroundColor Yellow
$AdminGroupError = ''
try {
    $AdminGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
    Get-LocalGroupMember -Group $AdminGroup -ErrorAction Stop | Format-Table Name, SID
} catch {
    $AdminGroupError = $_.Exception.Message
    Write-Host "  [INCOMPLETE] 管理员组查询失败：$AdminGroupError" -ForegroundColor Yellow
}
Add-CheckStatus 'Administrators' '管理员组成员' $(if ($AdminGroupError) { 'INCOMPLETE' } else { 'PASS' }) 0 $(if ($AdminGroupError) { 1 } else { 0 }) 'local_group_members.csv' $AdminGroupError
Write-Host ""

# ---------- 7. 检查映像劫持 (IFEO) ----------
Write-Host "[7] 检查映像劫持 (IFEO Debugger)..." -ForegroundColor Yellow
$IFEO_Paths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
)
$IFEO_Found = $false
$IFEOResults = @()
$IFEOErrors = @()
foreach ($IFEO_Path in $IFEO_Paths) {
    $ifeoKeys = @()
    try { if (Test-Path -LiteralPath $IFEO_Path) { $ifeoKeys = @(Get-ChildItem -LiteralPath $IFEO_Path -ErrorAction Stop) } }
    catch { $IFEOErrors += "$IFEO_Path：$($_.Exception.Message)" }
    $ifeoKeys | ForEach-Object {
        $Values = $null
        try { $Values = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop }
        catch { $IFEOErrors += "$($_.PSPath)：$($_.Exception.Message)" }
        if ($Values.Debugger -or $Values.GlobalFlag -or $Values.VerifierDlls) {
            $IFEOResults += [PSCustomObject]@{
                Image = $_.PSChildName; Debugger = $Values.Debugger
                GlobalFlag = $Values.GlobalFlag; VerifierDlls = $Values.VerifierDlls; RegistryPath = Convert-ToRegistryProviderPath $_.PSPath
            }
            $IFEO_Found = $true
        }
    }
}
if ($IFEOResults) {
    $IFEOResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\ifeo_risk.csv"
    $IFEOResults | ForEach-Object { Add-Finding 'Review' 'IFEO' "IFEO 映像劫持需核实 $($_.Image)" "RegistryPath=$($_.RegistryPath); Debugger=$($_.Debugger); GlobalFlag=$($_.GlobalFlag); VerifierDlls=$($_.VerifierDlls)" }
}
if (-not $IFEO_Found) { Write-Host "  本项未发现已检查的 IFEO 风险值。" -ForegroundColor Green }
Add-CheckStatus 'IFEO' '映像劫持配置' $(if ($IFEOErrors.Count -gt 0) { 'INCOMPLETE' } elseif ($IFEOResults.Count -gt 0) { 'FINDING' } else { 'PASS' }) $IFEOResults.Count $IFEOErrors.Count 'ifeo_risk.csv' ($IFEOErrors -join ' | ')
Write-Host ""

# ---------- 8. 检查 Hosts 文件 ----------
Write-Host "[8] 检查 Hosts 文件异常条目..." -ForegroundColor Yellow
$HostsPath = "C:\Windows\System32\drivers\etc\hosts"
$HostsError = ''
if (Test-Path $HostsPath) {
    try { $HostsContent = @(Get-Content -LiteralPath $HostsPath -ErrorAction Stop | Where-Object { $_ -notmatch '^\s*$' -and $_ -notmatch '^#' }) }
    catch { $HostsContent = @(); $HostsError = $_.Exception.Message }
    if ($HostsContent) {
        $HostsContent | ForEach-Object { [PSCustomObject]@{ HostsPath = $HostsPath; Entry = $_ } } | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\hosts_risk.csv"
        Add-Finding 'Review' 'Hosts' 'Hosts 文件存在非注释条目' ($HostsContent -join ' | ')
        Write-Host "  发现 Hosts 非注释条目 (请人工核实):" -ForegroundColor Yellow
        $HostsContent | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
    } else {
        Write-Host "  Hosts 文件无非注释条目。" -ForegroundColor Green
    }
} else { $HostsError = 'hosts 文件不存在' }
Add-CheckStatus 'Hosts' 'Hosts 文件' $(if ($HostsError) { 'INCOMPLETE' } elseif ($HostsContent.Count -gt 0) { 'FINDING' } else { 'PASS' }) @($HostsContent).Count $(if ($HostsError) { 1 } else { 0 }) 'hosts_risk.csv' $HostsError
Write-Host ""

# ---------- 9. 检查网络代理 ----------
Write-Host "[9] 检查网络代理配置..." -ForegroundColor Yellow
$ProxyError = ''
try { $Proxy = Get-ItemProperty -LiteralPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop }
catch { $Proxy = $null; $ProxyError = $_.Exception.Message }
if ($Proxy.ProxyEnable -eq 1) {
    [PSCustomObject]@{ RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; ProxyEnable = $Proxy.ProxyEnable; ProxyServer = $Proxy.ProxyServer } | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\proxy_risk.csv"
    Add-Finding 'Review' 'Proxy' '用户代理配置已启用' "ProxyServer=$($Proxy.ProxyServer)"
    Write-Host "  ! 代理已启用: $($Proxy.ProxyServer)" -ForegroundColor Red
} else {
    Write-Host "  代理未启用。" -ForegroundColor Green
}
netsh winhttp show proxy
Add-CheckStatus 'Proxy' '用户和 WinHTTP 代理' $(if ($ProxyError) { 'INCOMPLETE' } elseif ($Proxy.ProxyEnable -eq 1) { 'FINDING' } else { 'PASS' }) $(if ($Proxy.ProxyEnable -eq 1) { 1 } else { 0 }) $(if ($ProxyError) { 1 } else { 0 }) 'proxy_risk.csv' $ProxyError
Write-Host ""

# ---------- 10. 检查网络连接（关联 PID、进程名、路径和签名） ----------
Write-Host "[10] 检查网络连接..." -ForegroundColor Yellow
$NetResults = @()
$NetworkQueryError = ''
$KnownInternalPorts = @(53, 80, 443, 1433, 2049, 2375, 2376, 3306, 5432, 6379, 6443, 8080, 8443, 9090)
$ServicesByPid = @{}
$NetworkServiceQueryError = ''
try { $ServiceSnapshot = @(Get-CimInstance Win32_Service -ErrorAction Stop) } catch { $ServiceSnapshot = @(); $NetworkServiceQueryError = $_.Exception.Message }
$ServiceSnapshot | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object {
    $serviceProcessId = [int]$_.ProcessId
    if (-not $ServicesByPid.ContainsKey($serviceProcessId)) { $ServicesByPid[$serviceProcessId] = @() }
    $ServicesByPid[$serviceProcessId] += $_.Name
}
if (Get-Command Get-NetTCPConnection -ErrorAction Ignore) {
    try { $NetResults = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
        $p = $ProcessMap[[int]$_.OwningProcess]
        $lookupStatus = if ($p) { 'Found' } else { 'MissingFromSnapshot' }
        $pathStatus = if (-not $p) { 'Unavailable' } elseif ([string]::IsNullOrWhiteSpace($p.ExecutablePath)) { 'Empty' } elseif (Test-Path -LiteralPath $p.ExecutablePath -PathType Leaf) { 'OK' } else { 'NotFound' }
        $sig = if ($pathStatus -eq 'OK') { Get-CachedSignature $p.ExecutablePath } else { [PSCustomObject]@{ Status = 'NotChecked'; Signer = '' } }
        $reasons = @()
        if ($sig.Status -eq 'NotSigned' -and $_.State -notin @('TimeWait', 'Bound')) { $reasons += 'unsigned-process' }
        if ($_.RemoteAddress -match '^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.)' -and $_.RemotePort -notin $KnownInternalPorts) { $reasons += 'internal-nonstandard-port' }
        if ($_.RemoteAddress -notmatch '^(0\.0\.0\.0|::|127\.|169\.254\.)' -and $_.State -in @('Established', 'SynSent')) { $reasons += 'active-remote-connection' }
        $pathRisk = Get-PathRisk -Path $p.ExecutablePath -CommandLine $p.CommandLine -ProcessMap $ProcessMap
        if ($pathRisk) { $reasons += $pathRisk.Signals }
        $riskLevel = if ($reasons -contains 'unsigned-process' -and $reasons -contains 'internal-nonstandard-port') { 'High' } elseif ($reasons.Count -gt 0) { 'Review' } else { 'Info' }
        [PSCustomObject]@{
            State = $_.State; LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort
            RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort
            PID = $_.OwningProcess; ProcessLookupStatus = $lookupStatus
            ProcessName = $p.Name; ProcessPath = $p.ExecutablePath; PathLookupStatus = $pathStatus
            ServiceNames = ($ServicesByPid[[int]$_.OwningProcess] -join ';')
            CommandLine = $p.CommandLine; ParentProcessId = $p.ParentProcessId
            SignatureStatus = [string]$sig.Status; Risk = $riskLevel; RiskReasons = ($reasons -join ';')
        }
    }) } catch { $NetworkQueryError = $_.Exception.Message; $NetResults = @() }
} else {
    Write-Host "  [FALLBACK] Get-NetTCPConnection 不可用，保留 netstat 原始输出。" -ForegroundColor Yellow
    netstat -ano | Out-File "$ReportDir\netstat_fallback.txt" -Encoding utf8
    $NetworkQueryError = 'Get-NetTCPConnection 不可用，已使用 netstat 原始输出'
}
if ($NetResults) {
    $NetResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\network_connections.csv"
    $NetResults | Where-Object { $_.Risk -in @('High', 'Review') -and $_.State -notin @('TimeWait', 'Bound') } |
        Format-Table Risk, State, RemoteAddress, RemotePort, PID, ProcessName, SignatureStatus, RiskReasons -AutoSize
    $NetResults | Where-Object { $_.Risk -eq 'High' } | ForEach-Object {
        Add-Finding 'High' 'Network' "高风险网络连接 $($_.ProcessName) PID=$($_.PID)" "$($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort); $($_.RiskReasons)"
    }
} else {
    Write-Host "  未取得 TCP 连接对象；请检查权限和系统版本。" -ForegroundColor Yellow
}
if ($NetworkServiceQueryError -and $NetworkQueryError) { $NetworkQueryError = "$NetworkQueryError；服务关联查询失败：$NetworkServiceQueryError" }
elseif ($NetworkServiceQueryError) { $NetworkQueryError = "服务关联查询失败：$NetworkServiceQueryError" }
Add-CheckStatus 'Network' '网络连接' $(if ($NetworkQueryError) { 'INCOMPLETE' } elseif (@($NetResults | Where-Object { $_.Risk -in @('High', 'Review') }).Count -gt 0) { 'FINDING' } else { 'PASS' }) @($NetResults).Count $(if ($NetworkQueryError) { 1 } else { 0 }) 'network_connections.csv' $NetworkQueryError
Write-Host ""

# ---------- 11. WMI 事件订阅（含绑定关系解析） ----------
Write-Host "[11] 检查 WMI 持久化（含过滤器、消费者、绑定关系）..." -ForegroundColor Yellow

$FilterResult = Invoke-WmiSubscriptionQuery '__EventFilter'
$ConsumerResult = Invoke-WmiSubscriptionQuery '__EventConsumer'
$BindingResult = Invoke-WmiSubscriptionQuery '__FilterToConsumerBinding'
$Filters = $FilterResult.Data
$Consumers = $ConsumerResult.Data
$Bindings = $BindingResult.Data
@($Filters | ForEach-Object { [PSCustomObject]@{ ClassName='__EventFilter'; Name=$_.Name; Query=$_.Query; NamespaceName=$_.NamespaceName } } ) | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\wmi_filters.csv"
@($Consumers | ForEach-Object { [PSCustomObject]@{ ClassName=$_.__CLASS; Name=$_.Name; CommandLineTemplate=$_.CommandLineTemplate; ScriptingEngine=$_.ScriptingEngine; ScriptText=$_.ScriptText } } ) | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\wmi_consumers.csv"
@($Bindings | ForEach-Object { [PSCustomObject]@{ Filter=[string]$_.Filter; Consumer=[string]$_.Consumer } } ) | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\wmi_bindings.csv"
@($FilterResult, $ConsumerResult, $BindingResult) |
    Where-Object { $_.Status -ne 'PASS' } |
    ForEach-Object { Write-Host "  [WMI $($_.Status)] $($_.Error)" -ForegroundColor Red }

if ($Bindings) {
    Write-Host "  发现 WMI 绑定关系 (请核实):" -ForegroundColor Yellow
    $Bindings | ForEach-Object {
        $fName = "$($_.Filter)" -replace '.*Name="([^"]+)".*', '$1'
        $cName = "$($_.Consumer)" -replace '.*Name="([^"]+)".*', '$1'
        [PSCustomObject]@{ Filter = $fName; Consumer = $cName }
    } | Format-Table -AutoSize
} else {
    Write-Host "  查询未返回 WMI 绑定；仍需确认查询无错误。" -ForegroundColor Green
}

$CmdResult = Invoke-WmiSubscriptionQuery 'CommandLineEventConsumer'
$ScriptResult = Invoke-WmiSubscriptionQuery 'ActiveScriptEventConsumer'
$CmdConsumers = $CmdResult.Data
$ScriptConsumers = $ScriptResult.Data
@($CmdResult, $ScriptResult) | Where-Object { $_.Status -ne 'PASS' } |
    ForEach-Object { Write-Host "  [WMI $($_.Status)] $($_.Error)" -ForegroundColor Red }
if ($CmdConsumers) {
    Write-Host "  ! 发现命令行消费者（需结合基线核实）：" -ForegroundColor Yellow
    $CmdConsumers | Select-Object Name, CommandLineTemplate | Format-Table -AutoSize
}
if ($ScriptConsumers) {
    Write-Host "  ! 发现脚本消费者（需结合基线核实）：" -ForegroundColor Yellow
    $ScriptConsumers | Select-Object Name, ScriptingEngine, ScriptText | Format-List
}
$WmiNonSystemBindings = @($Bindings | Where-Object { "$($_.Filter)$($_.Consumer)" -notmatch '(?i)SCM Event Log Filter|SCM Event Log Consumer|NTEventLogEventConsumer' })
if ($WmiNonSystemBindings -or $CmdConsumers -or $ScriptConsumers) {
    $wmiSummary = @(
        @($Bindings | ForEach-Object { "Binding Filter=$($_.Filter); Consumer=$($_.Consumer)" })
        @($CmdConsumers | ForEach-Object { "CommandLineConsumer Name=$($_.Name); CommandLine=$($_.CommandLineTemplate)" })
        @($ScriptConsumers | ForEach-Object { "ActiveScriptConsumer Name=$($_.Name); Engine=$($_.ScriptingEngine)" })
    ) -join ' | '
    $wmiSummary = if ($WmiNonSystemBindings) { $wmiSummary } else { ($wmiSummary + '；发现命令行或脚本消费者') }
    Add-Finding 'Review' 'WMI' '发现 WMI 事件订阅持久化对象' $wmiSummary
    Add-CheckStatus 'WMI' 'WMI 事件订阅' 'FINDING' @($Bindings).Count 0 'wmi_filters.csv, wmi_consumers.csv, wmi_bindings.csv'
} elseif (@($FilterResult, $ConsumerResult, $BindingResult, $CmdResult, $ScriptResult) | Where-Object { $_.Status -ne 'PASS' }) {
    Add-CheckStatus 'WMI' 'WMI 事件订阅' 'INCOMPLETE' 0 1 'wmi_filters.csv, wmi_consumers.csv, wmi_bindings.csv' 'WMI 查询未全部完成'
} else {
    Add-CheckStatus 'WMI' 'WMI 事件订阅' 'PASS' 0 0 'wmi_filters.csv, wmi_consumers.csv, wmi_bindings.csv'
}
Write-Host ""

# ---------- 12. 检查 Web 目录 Webshell（时间线 + 可配置深度 + 全量结果） ----------
Write-Host "[12] 检查 Web 目录脚本文件（不以 CreationTime 作为唯一条件）..." -ForegroundColor Yellow
$ConfiguredWebDirs = @()
$webDirs = @("C:\inetpub\wwwroot", "C:\xampp\htdocs", "C:\nginx\html")
$IisConfig = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
if (Test-Path -LiteralPath $IisConfig) {
    try {
        $iisXml = [xml](Get-Content -LiteralPath $IisConfig -Raw -ErrorAction Stop)
        foreach ($virtualDirectory in @($iisXml.SelectNodes('//virtualDirectory[@physicalPath]'))) {
            $physicalPath = [Environment]::ExpandEnvironmentVariables($virtualDirectory.physicalPath)
            if ($physicalPath -and $physicalPath -notmatch '^%') { $webDirs += $physicalPath }
        }
    } catch { }
}
$webDirs += $ConfiguredWebDirs
$webDirs = @($webDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
$WebDepth = 8
$WebMaxFilesPerRoot = 20000
$WebFound = $false
$AllWebResults = @()
$WebErrors = @()
foreach ($dir in $webDirs) {
    if (Test-Path $dir) {
        Write-Host "  扫描 $dir ..." -ForegroundColor DarkGray
        $webFiles = @()
        try { $webFiles = @(Get-ChildItem -LiteralPath $dir -Recurse -Depth $WebDepth -File -ErrorAction Stop) }
        catch { $WebErrors += "$dir：$($_.Exception.Message)" }
        $WebResults = @($webFiles |
            Where-Object { $_.Extension -match "\.(php|jsp|aspx|asp|ashx|asmx|asa|cer|phtml|php[0-9]?)$" } |
            Select-Object -First $WebMaxFilesPerRoot |
            ForEach-Object {
                $hash = Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction Ignore
                $contentRisk = Get-WebContentSignals $_.FullName
                [PSCustomObject]@{
                    FullName = $_.FullName; Length = $_.Length
                    CreationTimeUtc = $_.CreationTimeUtc; LastWriteTimeUtc = $_.LastWriteTimeUtc
                    LastAccessTimeUtc = $_.LastAccessTimeUtc; SHA256 = $hash.Hash
                    HasSuspiciousString = $contentRisk.HasSuspiciousString
                    SuspiciousStrings = $contentRisk.SuspiciousStrings
                    ReadStatus = $contentRisk.ReadStatus; ReadError = $contentRisk.ReadError; ContentReadLimit = $contentRisk.MaxBytes
                }
            })
        $AllWebResults += $WebResults
        if ($WebResults) { $WebResults | Select-Object -First 20 | Format-Table FullName, Length, CreationTimeUtc, LastWriteTimeUtc -AutoSize }
        $WebFound = $true
    }
}
if (-not $WebFound) { Write-Host "  未检测到常见 Web 站点目录。" -ForegroundColor Green }
if ($AllWebResults) {
    $AllWebResults | Export-ExcelCsv -Path "$ReportDir\web_script_inventory.csv"
    $AllWebResults | Where-Object { $_.HasSuspiciousString } | ForEach-Object { Add-Finding 'Review' 'Webshell' "Web 脚本内容需核实 $($_.FullName)" "SHA256=$($_.SHA256); SuspiciousStrings=$($_.SuspiciousStrings); ReadStatus=$($_.ReadStatus)" }
}
Write-Host "  深度限制为 $WebDepth 层；更深目录和未列出的站点路径未覆盖。" -ForegroundColor Yellow
Add-CheckStatus 'WebScripts' 'Web 脚本目录' $(if ($WebErrors.Count -gt 0) { 'INCOMPLETE' } elseif (@($AllWebResults | Where-Object HasSuspiciousString).Count -gt 0) { 'FINDING' } else { 'PASS' }) $AllWebResults.Count $WebErrors.Count 'web_script_inventory.csv' ($WebErrors -join ' | ')
Write-Host ""

# ---------- 13. 检查 Temp 目录近期可疑文件 ----------
Write-Host "[13] 检查 Temp 目录下近3天时间线内的 EXE/DLL..." -ForegroundColor Yellow
$TempPaths = @("$env:TEMP", "C:\Windows\Temp")
$TempFound = $false
$TempResults = @()
$TempErrors = @()
$TempCutoff = (Get-Date).ToUniversalTime().AddDays(-3)
foreach ($tmp in $TempPaths) {
    if (Test-Path $tmp) {
        $tempFiles = @()
        try { $tempFiles = @(Get-ChildItem -LiteralPath $tmp -Recurse -Depth 2 -File -ErrorAction Stop) }
        catch { $TempErrors += "$tmp：$($_.Exception.Message)" }
        $tempFiles |
            Where-Object {
                $_.Extension -match "\.(exe|dll|sys|ocx)$" -and
                ($_.CreationTimeUtc -gt $TempCutoff -or $_.LastWriteTimeUtc -gt $TempCutoff)
            } |
            ForEach-Object {
                $sig = Get-CachedSignature $_.FullName
                $hash = Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction Ignore
                $TempResults += [PSCustomObject]@{
                    FullName = $_.FullName; Extension = $_.Extension; Length = $_.Length
                    CreationTimeUtc = $_.CreationTimeUtc; LastWriteTimeUtc = $_.LastWriteTimeUtc
                    SignatureStatus = [string]$sig.Status; Signer = $sig.Signer; SHA256 = $hash.Hash
                }
                $tempRisk = if ($sig.Status -in @('NotSigned', 'NotFound', 'UnknownError')) { 'Review' } else { 'Info' }
                Write-Host "  [$tempRisk] 时间线内文件: $($_.FullName)" -ForegroundColor $(if ($tempRisk -eq 'Review') { 'Yellow' } else { 'Gray' })
                $hashPrefix = if ($hash.Hash) { $hash.Hash.Substring(0, [Math]::Min(16, $hash.Hash.Length)) } else { 'Unavailable' }
                Write-Host "       签名: $($sig.Status); SHA256: $hashPrefix; 创建: $($_.CreationTimeUtc); 修改: $($_.LastWriteTimeUtc)" -ForegroundColor Gray
                $TempFound = $true
            }
    }
}
if ($TempResults) {
    $TempResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\temp_timeline.csv"
} else { Write-Host "  Temp 目录时间线内无目标扩展名文件。" -ForegroundColor Green }
Add-CheckStatus 'TempTimeline' 'Temp 文件时间线' $(if ($TempErrors.Count -gt 0) { 'INCOMPLETE' } else { 'PASS' }) $TempResults.Count $TempErrors.Count 'temp_timeline.csv' ($TempErrors -join ' | ')
Write-Host ""

# ---------- 14. 高级持久化补充 ----------
Write-Host "[14] 检查 BITS、Defender 排除项和高级注册表持久化..." -ForegroundColor Yellow
if (Get-Command Get-BitsTransfer -ErrorAction Ignore) {
    $BitsQueryError = ''
    try {
        $BitsResults = @(Get-BitsTransfer -AllUsers -ErrorAction Stop |
            Select-Object DisplayName, OwnerAccount, JobState, CreationTime, ModificationTime,
                @{N='RemoteNames';E={$_.FileList.RemoteName}}, @{N='LocalNames';E={$_.FileList.LocalName}})
    } catch {
        $BitsResults = @()
        $BitsQueryError = $_.Exception.Message
    }
    if ($BitsResults) {
        $BitsResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\bits_jobs.csv"
        $BitsResults | Format-Table DisplayName, OwnerAccount, JobState, RemoteNames, LocalNames -AutoSize
        $BitsResults | Where-Object {
            $_.RemoteNames -notmatch '(?i)mozilla\.net|microsoft\.com|windowsupdate\.com|googleapis\.com|adobe\.com' -or
            $_.LocalNames -notmatch '(?i)\\ProgramData\\Mozilla-|\\Microsoft\\Windows\\' -or
            $_.JobState -in @('Error', 'Suspended')
        } | ForEach-Object { Add-Finding 'Review' 'BITS' "BITS 任务需核实 $($_.DisplayName)" "Owner=$($_.OwnerAccount); State=$($_.JobState); RemoteNames=$($_.RemoteNames); LocalNames=$($_.LocalNames)" }
    }
    $bitsRiskCount = @($BitsResults | Where-Object {
        $_.RemoteNames -notmatch '(?i)mozilla\.net|microsoft\.com|windowsupdate\.com|googleapis\.com|adobe\.com' -or
        $_.LocalNames -notmatch '(?i)\\ProgramData\\Mozilla-|\\Microsoft\\Windows\\' -or
        $_.JobState -in @('Error', 'Suspended')
    }).Count
    Add-CheckStatus 'BITS' 'BITS 后台传输任务' $(if ($BitsQueryError) { 'INCOMPLETE' } elseif ($bitsRiskCount -gt 0) { 'FINDING' } else { 'PASS' }) @($BitsResults).Count $(if ($BitsQueryError) { 1 } else { 0 }) 'bits_jobs.csv' $BitsQueryError
} else {
    Add-CheckStatus 'BITS' 'BITS 后台传输任务' 'UNSUPPORTED' 0 0 'bits_jobs.csv' 'Get-BitsTransfer 不可用'
}
if (Get-Command Get-MpPreference -ErrorAction Ignore) {
    $DefenderQueryError = ''
    try { $DefenderPref = Get-MpPreference -ErrorAction Stop }
    catch { $DefenderPref = $null; $DefenderQueryError = $_.Exception.Message }
    if ($null -eq $DefenderPref) {
        Add-CheckStatus 'Defender' 'Defender 配置' 'INCOMPLETE' 0 1 'defender_preferences.txt' $(if ($DefenderQueryError) { $DefenderQueryError } else { 'Get-MpPreference 未返回配置对象' })
    } else {
    $DefenderPref |
        Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension, DisableRealtimeMonitoring |
        Tee-Object -FilePath "$ReportDir\defender_preferences.txt" |
        Format-List
    @(
        @($DefenderPref.ExclusionPath) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [PSCustomObject]@{ Type = 'Path'; Value = [string]$_ } }
        @($DefenderPref.ExclusionProcess) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [PSCustomObject]@{ Type = 'Process'; Value = [string]$_ } }
        @($DefenderPref.ExclusionExtension) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [PSCustomObject]@{ Type = 'Extension'; Value = [string]$_ } }
    ) | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\defender_exclusions.csv"
    $DefenderHasRisk = $false
    if ($DefenderPref.DisableRealtimeMonitoring -eq $true) {
        Add-Finding 'High' 'Defender' 'Microsoft Defender 实时防护已关闭' '请核实是否由企业安全基线或第三方杀软替代。'
        $DefenderHasRisk = $true
    }
    $dangerousPathPatterns = @(
        '(?i)^C:\\?\*?$', '(?i)^C:\\Windows(?:\\|$)', '(?i)^C:\\ProgramData(?:\\|$)',
        '(?i)^C:\\Users\\Public(?:\\|$)', '(?i)^C:\\Users\\[^\\]+\\AppData(?:\\|$)', '(?i)^C:\\(?:Windows\\)?Temp(?:\\|$)'
    )
    $dangerousPaths = @($DefenderPref.ExclusionPath | Where-Object {
        $path = [string]$_
        $dangerousPathPatterns | Where-Object { $path -match $_ }
    })
    foreach ($path in $dangerousPaths) {
        Add-Finding 'High' 'Defender' 'Microsoft Defender 存在危险路径排除' "排除路径=$path；该位置可能使攻击者文件绕过实时扫描。"
        $DefenderHasRisk = $true
    }
    $dangerousProcesses = @($DefenderPref.ExclusionProcess | Where-Object { $_ -match '(?i)(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$' })
    foreach ($process in $dangerousProcesses) {
        Add-Finding 'High' 'Defender' 'Microsoft Defender 排除了高风险解释器进程' "排除进程=$process；该进程启动的文件可能绕过实时扫描。"
        $DefenderHasRisk = $true
    }
    $dangerousExtensions = @($DefenderPref.ExclusionExtension | Where-Object { $_ -match '(?i)^\.?((exe|dll|sys|ps1|bat|cmd|js|vbs|wsf))$' })
    foreach ($extension in $dangerousExtensions) {
        Add-Finding 'High' 'Defender' 'Microsoft Defender 排除了高风险文件扩展名' "排除扩展名=$extension；该类型文件可能绕过实时扫描。"
        $DefenderHasRisk = $true
    }
    Add-CheckStatus 'Defender' 'Defender 配置' $(if ($DefenderHasRisk) { 'FINDING' } else { 'PASS' }) 1 0 'defender_preferences.txt'
    }
} else {
    Get-Service WinDefend -ErrorAction Ignore | Select-Object Name, Status, StartType |
        Tee-Object -FilePath "$ReportDir\defender_service_status.txt" |
        Format-Table -AutoSize
    Add-CheckStatus 'Defender' 'Defender 配置' 'UNSUPPORTED' 0 0 'defender_preferences.txt' 'Get-MpPreference 不可用'
}
$AdvancedKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa",
    "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"
)
$AdvancedResults = @()
$AdvancedErrors = @()
foreach ($Key in $AdvancedKeys) {
    if (Test-Path $Key) {
        Write-Host "  $Key" -ForegroundColor Gray
        $advancedProps = $null
        try { $advancedProps = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop }
        catch { $AdvancedErrors += "$Key：$($_.Exception.Message)" }
        foreach ($property in $advancedProps.PSObject.Properties) {
            if ($property.Name -notlike 'PS*') {
                $AdvancedResults += [PSCustomObject]@{
                    RegistryPath = $Key; ValueName = $property.Name; ValueData = [string]$property.Value
                }
            }
        }
    }
}
$AdvancedResultsWithContext = @($AdvancedResults | Add-ContextProperties)
$AdvancedResultsWithContext | Export-ExcelCsv -Path "$ReportDir\advanced_registry.csv"
$AdvancedResultsWithContext | ConvertTo-Json -Depth 5 | Out-File "$ReportDir\advanced_registry.json" -Encoding utf8
$AdvancedResultsWithContext | Where-Object {
    $suspiciousData = if ($_.ValueName -eq 'PendingFileRenameOperations') {
        # This value commonly contains updater cleanup paths; keep it in inventory without escalating path location alone.
        $_.ValueData -match '(?i)powershell|mshta|rundll32|regsvr32|certutil|bitsadmin'
    } else {
        $_.ValueData -match '(?i)powershell|mshta|rundll32|regsvr32|certutil|bitsadmin|\\Temp(\\|$)|\\Users\\Public(\\|$)'
    }
    $suspiciousNamedValue = switch -Regex ($_.ValueName) {
        '^(?i)Debugger$' { [bool]$_.ValueData }
        '^(?i)AppInit_DLLs$' { [bool]$_.ValueData }
        '^(?i)BootExecute$' { [bool]($_.ValueData -and $_.ValueData -notmatch '(?i)^autocheck autochk /q /v \*$') }
        '^(?i)Shell$' { [bool]($_.ValueData -and $_.ValueData -notmatch '(?i)^explorer\.exe$') }
        '^(?i)Userinit$' { [bool]($_.ValueData -and $_.ValueData -notmatch '(?i)^C:\\Windows\\System32\\userinit\.exe,?$') }
        default { $false }
    }
    $suspiciousData -or $suspiciousNamedValue
} | ForEach-Object {
    Add-Finding 'Review' 'AdvancedRegistry' "高级注册表值需核实 $($_.ValueName)" "RegistryPath=$($_.RegistryPath); ValueData=$($_.ValueData)"
}
$WinlogonError = ''
try { $Winlogon = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop }
catch { $Winlogon = $null; $WinlogonError = $_.Exception.Message }
if ($Winlogon.AutoAdminLogon -eq '1' -or $Winlogon.AutoAdminLogon -eq 1) {
    Add-Finding 'Review' 'Authentication' 'AutoAdminLogon 已启用' "DefaultUserName=$($Winlogon.DefaultUserName); DefaultPasswordPresent=$([bool]$Winlogon.DefaultPassword)"
}
if ($Winlogon.DefaultPassword) {
    Add-Finding 'High' 'Authentication' 'Winlogon 存在 DefaultPassword 值' '未记录密码内容；请按变更流程轮换凭据并核实自动登录配置。'
}
Add-CheckStatus 'Winlogon' 'Winlogon 自动登录' $(if ($WinlogonError) { 'INCOMPLETE' } elseif ($Winlogon.AutoAdminLogon -eq '1' -or $Winlogon.DefaultPassword) { 'FINDING' } else { 'PASS' }) 1 $(if ($WinlogonError) { 1 } else { 0 }) 'advanced_registry.csv' $WinlogonError
if ($AdvancedResultsWithContext) { $AdvancedResultsWithContext | Format-Table RegistryPath, ValueName, ValueData -AutoSize }
Add-CheckStatus 'AdvancedRegistry' '高级注册表持久化' $(if ($AdvancedErrors.Count -gt 0) { 'INCOMPLETE' } elseif (@($Findings | Where-Object Category -eq 'AdvancedRegistry').Count -gt 0) { 'FINDING' } else { 'PASS' }) $AdvancedResultsWithContext.Count $AdvancedErrors.Count 'advanced_registry.csv' ($AdvancedErrors -join ' | ')
Write-Host "  本项合法值较多，必须与基线核对。" -ForegroundColor Yellow
Write-Host ""

# ---------- 15. 受控 NTFS ADS 检查 ----------
Write-Host "[15] 检查高风险目录中的 NTFS 备用数据流（受资源上限保护）..." -ForegroundColor Yellow
$AdsRoots = @("$env:TEMP", "C:\Windows\Temp", "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", "C:\Users\Public") | Where-Object { Test-Path $_ }
$AdsDepth = 2
$AdsMaxFiles = 10000
$AdsMaxSeconds = 120
$AdsResults = @()
$AdsErrors = @()
$ChildItemCommand = Get-Command Get-ChildItem -ErrorAction Ignore
if ($ChildItemCommand -and $ChildItemCommand.Parameters.ContainsKey('Stream')) {
    $AdsStarted = Get-Date
    $AdsFilesScanned = 0
    $AdsStoppedByLimit = $false
    foreach ($root in $AdsRoots) {
        $adsFiles = @()
        try { $adsFiles = @(Get-ChildItem -LiteralPath $root -Recurse -Depth $AdsDepth -File -ErrorAction Stop) }
        catch { $AdsErrors += "$root：$($_.Exception.Message)" }
        foreach ($file in $adsFiles) {
            if ($AdsFilesScanned -ge $AdsMaxFiles -or ((Get-Date) - $AdsStarted).TotalSeconds -ge $AdsMaxSeconds) { $AdsStoppedByLimit = $true; break }
            $AdsFilesScanned++
            try { $AdsResults += @($file | Get-Item -Stream * -ErrorAction Stop | Where-Object { $_.Stream -notin @(':$DATA', 'Zone.Identifier') } | Select-Object Path, Stream, Length) }
            catch { $AdsErrors += "$($file.FullName)：$($_.Exception.Message)" }
        }
        if ($AdsStoppedByLimit) { break }
    }
    if ($AdsResults) {
        $AdsResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\alternate_data_streams.csv"
        $AdsResults | Format-Table -AutoSize
        $AdsResults | ForEach-Object { Add-Finding 'Review' 'ADS' "发现 NTFS 备用数据流 $($_.Path)" "Stream=$($_.Stream); Length=$($_.Length)" }
    } else { Write-Host "  未发现排除 Zone.Identifier 后的 ADS。" -ForegroundColor Green }
    if ($AdsStoppedByLimit) { Write-Host "  ADS 扫描达到资源上限，已停止继续遍历。" -ForegroundColor Yellow }
    Add-CheckStatus 'ADS' '备用数据流' $(if ($AdsErrors.Count -gt 0) { 'INCOMPLETE' } elseif ($AdsStoppedByLimit) { 'LIMITED' } elseif ($AdsResults.Count -gt 0) { 'FINDING' } else { 'PASS' }) $AdsFilesScanned $AdsErrors.Count 'alternate_data_streams.csv' $(if ($AdsErrors.Count -gt 0) { $AdsErrors -join ' | ' } elseif ($AdsStoppedByLimit) { "已扫描 $AdsFilesScanned 个文件，达到深度/数量/时间限制" } else { '' })
} else {
    Add-CheckStatus 'ADS' '备用数据流' 'UNSUPPORTED' 0 0 'alternate_data_streams.csv' 'Stream 参数不可用'
}
Write-Host "  本项只扫描受控目录；ADS 命中是线索，不等于恶意。" -ForegroundColor Yellow
Write-Host ""

# 外部 RDP 连接的事件摘要，失败时只记录状态，不修改系统策略。
$ExternalRdp = @($NetResults | Where-Object {
    $_.LocalPort -eq 3389 -and $_.State -eq 'Established' -and
    -not (Test-IsInternalAddress $_.RemoteAddress)
} | Sort-Object RemoteAddress -Unique)
if ($ExternalRdp) {
    $RdpEventError = ''
    try {
        $RdpEventRecords = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624,4625,4778,4779; StartTime = (Get-Date).AddHours(-24) } -ErrorAction Stop)
    } catch {
        $RdpEventRecords = @()
        $RdpEventError = $_.Exception.Message
        "RDP 事件查询失败：$RdpEventError" | Out-File "$ReportDir\rdp_security_events.txt" -Encoding utf8
    }
    $RdpEvents = @($RdpEventRecords | Select-Object TimeCreated, Id, Message)
    if (-not $RdpEventError) { $RdpEvents | Out-File "$ReportDir\rdp_security_events.txt" -Encoding utf8 }
    $ExternalRdp | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\rdp_activity.csv"
    $ExternalRdpAddresses = @($ExternalRdp | Select-Object -ExpandProperty RemoteAddress -Unique)
    $RdpLogonResults = @()
    foreach ($event in @($RdpEventRecords)) {
        $data = Get-EventDataMap $event
        if ($data.IpAddress -notin $ExternalRdpAddresses) { continue }
        $RdpLogonResults += [PSCustomObject]@{
            TimeCreated = $event.TimeCreated; EventId = $event.Id
            AccountName = $data.TargetUserName; DomainName = $data.TargetDomainName
            LogonType = $data.LogonType; IpAddress = $data.IpAddress
            WorkstationName = $data.WorkstationName; TargetLogonId = $data.TargetLogonId
            Status = if ($event.Id -eq 4624) { 'Success' } elseif ($event.Id -eq 4625) { 'Failure' } elseif ($event.Id -eq 4778) { 'Reconnect' } else { 'Disconnect' }
        }
    }
    if ($RdpLogonResults) { $RdpLogonResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\rdp_logon_events.csv" }
    $RdpSuccessfulLogonAddresses = @($RdpLogonResults | Where-Object { $_.EventId -eq 4624 -and [string]$_.LogonType -eq '10' } | Select-Object -ExpandProperty IpAddress -Unique)
    foreach ($address in $RdpSuccessfulLogonAddresses) {
        Add-Finding 'High' 'RDP' '检测到外部 RDP 成功登录' "外部地址=$address；匹配 EventId=4624、LogonType=10。"
    }
    foreach ($connection in @($ExternalRdp | Where-Object { $_.RemoteAddress -notin $RdpSuccessfulLogonAddresses })) {
        Add-Finding 'Review' 'RDP' '检测到非内网地址连接本机 RDP' "仅发现外部 TCP 连接，未据此判断登录成功：$($connection.RemoteAddress) -> $($connection.LocalAddress):3389; PID=$($connection.PID)"
    }
    $ExternalRdp | ForEach-Object {
        $rdpRisk = if ($_.RemoteAddress -in $RdpSuccessfulLogonAddresses) { 'High' } else { 'Review' }
        Write-Host "[$rdpRisk] 外部地址连接本机 RDP: $($_.RemoteAddress) -> $($_.LocalAddress):3389" -ForegroundColor $(if ($rdpRisk -eq 'High') { 'Red' } else { 'Yellow' })
    }
    Add-CheckStatus 'RDP' 'RDP 外部连接与登录事件' $(if ($RdpEventError) { 'INCOMPLETE' } elseif ($RdpLogonResults) { 'FINDING' } else { 'PASS' }) $ExternalRdp.Count $(if ($RdpEventError) { 1 } else { 0 }) 'rdp_activity.csv' $(if ($RdpEventError) { $RdpEventError } elseif ($RdpLogonResults) { '' } else { '未找到与当前外部地址匹配的安全日志事件' })
} else {
    Add-CheckStatus 'RDP' 'RDP 外部连接与登录事件' 'PASS' 0 0 'rdp_activity.csv'
}

# ---------- 17. 组策略启动/登录脚本 ----------
Write-Host "[17] 检查本地/域组策略脚本、参数和来源..." -ForegroundColor Yellow
$PolicyScriptResults = @()
$SeenPolicyFiles = @{}
$PolicyScriptErrors = @()
$PolicyScriptExtensions = @('.bat', '.cmd', '.ps1', '.vbs', '.js', '.wsf', '.exe')
$PolicyRoots = @(
    @{ Path = 'C:\Windows\System32\GroupPolicy\Machine\Scripts'; Scope = 'LocalMachinePolicy' },
    @{ Path = 'C:\Windows\System32\GroupPolicy\User\Scripts'; Scope = 'LocalUserPolicy' },
    @{ Path = 'C:\Windows\System32\GroupPolicy'; Scope = 'LocalPolicyRoot' }
)
$PolicyParametersByFile = @{}
try { $PolicyIniFiles = @(Get-ChildItem 'C:\Windows\System32\GroupPolicy' -Recurse -Filter 'scripts.ini' -Force -ErrorAction Stop) }
catch { $PolicyIniFiles = @(); $PolicyScriptErrors += $_.Exception.Message }
foreach ($ini in $PolicyIniFiles) {
    $commands = @{}
    $parameters = @{}
    try { $iniLines = @(Get-Content -LiteralPath $ini.FullName -ErrorAction Stop) }
    catch { $iniLines = @(); $PolicyScriptErrors += "$($ini.FullName)：$($_.Exception.Message)" }
    foreach ($line in $iniLines) {
        if ($line -match '^\s*(\d+)CmdLine\s*=\s*(.+)$') { $commands[$matches[1]] = $matches[2].Trim() }
        if ($line -match '^\s*(\d+)Parameters\s*=\s*(.*)$') { $parameters[$matches[1]] = $matches[2].Trim() }
    }
    foreach ($index in $commands.Keys) {
        $name = [IO.Path]::GetFileName($commands[$index]).ToLowerInvariant()
        if ($name) { $PolicyParametersByFile[$name] = [string]$parameters[$index] }
    }
}
foreach ($root in $PolicyRoots) {
    if (Test-Path $root.Path) {
        $policyFiles = @()
        try { $policyFiles = @(Get-ChildItem -LiteralPath $root.Path -Recurse -File -Force -ErrorAction Stop) }
        catch { $PolicyScriptErrors += "$($root.Path)：$($_.Exception.Message)" }
        $policyFiles |
            Where-Object { $_.Extension.ToLowerInvariant() -in $PolicyScriptExtensions } |
            ForEach-Object {
                $policyKey = $_.FullName.ToLowerInvariant()
                if ($SeenPolicyFiles.ContainsKey($policyKey)) { return }
                $SeenPolicyFiles[$policyKey] = $true
                $type = if ($_.FullName -match '(?i)Startup') { 'Startup' }
                    elseif ($_.FullName -match '(?i)Shutdown') { 'Shutdown' }
                    elseif ($_.FullName -match '(?i)Logon') { 'Logon' }
                    elseif ($_.FullName -match '(?i)Logoff') { 'Logoff' }
                    else { 'PolicyScript' }
                $parameters = $PolicyParametersByFile[$_.Name.ToLowerInvariant()]
                $PolicyScriptResults += Get-PolicyScriptRecord $_ $root.Scope $type $parameters
            }
    }
}

# scripts.ini 和组策略注册表是配置证据，即使脚本文件没有命中特征也要保存。
$ScriptsIni = $PolicyIniFiles
foreach ($ini in $ScriptsIni) {
    try { Get-Content -LiteralPath $ini.FullName -ErrorAction Stop | Out-File "$ReportDir\$($ini.BaseName)_$($ini.Directory.Name).txt" -Encoding utf8 }
    catch { $PolicyScriptErrors += "$($ini.FullName)：$($_.Exception.Message)" }
}
$PolicyRegistryPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\User\Scripts'
)
$PolicyRegistryResults = @()
$PolicyRegistryErrors = @()
foreach ($policyPath in $PolicyRegistryPaths) {
    $hive = if ($policyPath -like 'HKLM:*') { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::CurrentUser }
    $subPath = $policyPath -replace '^HKLM:\\', '' -replace '^HKCU:\\', ''
    $baseKey = $null
    $rootKey = $null
    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Default)
        $rootKey = $baseKey.OpenSubKey($subPath)
        if ($null -eq $rootKey) { continue }
        $keysToRead = New-Object System.Collections.Generic.List[object]
        $keyStack = New-Object System.Collections.Generic.Stack[object]
        $keyStack.Push([PSCustomObject]@{ Key = $rootKey; Path = $policyPath })
        while ($keyStack.Count -gt 0) {
            $current = $keyStack.Pop()
            $keysToRead.Add($current.Key)
            try {
                foreach ($relative in $current.Key.GetSubKeyNames()) {
                    try {
                        $child = $current.Key.OpenSubKey($relative)
                        if ($child) {
                            $keyStack.Push([PSCustomObject]@{ Key = $child; Path = "$($current.Path)\$relative" })
                        }
                    } catch {
                        $PolicyRegistryErrors += [PSCustomObject]@{ RegistryPath = "$($current.Path)\$relative"; Status = 'ERROR'; Error = $_.Exception.Message }
                    }
                }
            } catch {
                $PolicyRegistryErrors += [PSCustomObject]@{ RegistryPath = $current.Path; Status = 'ERROR'; Error = $_.Exception.Message }
            }
        }
        foreach ($key in $keysToRead) {
            try {
                foreach ($valueName in $key.GetValueNames()) {
                    $value = $key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $valueText = [string]$value
                    $parameterSignals = if ($valueName -match '(?i)Parameters|CmdLine|Script') {
                        @([regex]::Matches($valueText, '(?i)powershell(?:\.exe)?|-enc\b|FromBase64String|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|curl(?:\.exe)?|wget(?:\.exe)?|Invoke-WebRequest|Start-BitsTransfer') | ForEach-Object { $_.Value } | Select-Object -Unique) -join ';'
                    } else { '' }
                    $PolicyRegistryResults += [PSCustomObject]@{
                        RegistryPath = Convert-ToRegistryProviderPath $key.Name; ValueName = if ($valueName) { $valueName } else { '(Default)' }
                        ValueData = $valueText; ParameterRiskSignals = $parameterSignals; Status = 'OK'
                    }
                    if ($parameterSignals) {
                        Add-Finding 'Review' 'GroupPolicyRegistry' '组策略注册表参数包含高风险命令特征' "RegistryPath=$($key.Name); ValueName=$valueName; Signals=$parameterSignals"
                    }
                }
            } catch {
                $PolicyRegistryErrors += [PSCustomObject]@{ RegistryPath = $key.Name; Status = 'ERROR'; Error = $_.Exception.Message }
            } finally {
                if ($key -ne $rootKey) { $key.Dispose() }
            }
        }
    } catch {
        $PolicyRegistryErrors += [PSCustomObject]@{ RegistryPath = $policyPath; Status = 'ERROR'; Error = $_.Exception.Message }
    } finally {
        if ($rootKey) { $rootKey.Dispose() }
        if ($baseKey) { $baseKey.Dispose() }
    }
}
if ($PolicyScriptResults) {
    $PolicyScriptResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\group_policy_scripts.csv"
    $PolicyScriptResults | ForEach-Object {
        $level = if ($_.Risk -eq 'High') { 'High' } else { 'Review' }
        Add-Finding $level 'GroupPolicy' "组策略脚本需核实 $($_.ScriptPath)" "Scope=$($_.Scope); Type=$($_.ScriptType); Parameters=$($_.Parameters); ContentSignals=$($_.SuspiciousStrings); ParameterSignals=$($_.ParameterRiskSignals)"
    }
    $PolicyScriptResults | Format-Table Risk, Scope, ScriptType, SignatureStatus, ScriptPath -AutoSize
    $PolicyScriptResults | ForEach-Object {
        Write-Host "  [$($_.Risk)] 组策略脚本: $($_.ScriptPath)" -ForegroundColor $(if ($_.Risk -eq 'High') { 'Red' } else { 'Yellow' })
        Write-Host "       说明: 该文件可能在启动/登录阶段执行，请结合 gpresult.html 和脚本内容核实。" -ForegroundColor Yellow
        if ($_.SuspiciousStrings) { Write-Host "       特征: $($_.SuspiciousStrings)" -ForegroundColor Red }
        else { Write-Host "       特征: 未命中当前字符串规则；这不代表脚本安全。" -ForegroundColor Yellow }
        if ($_.Parameters) { Write-Host "       参数: $($_.Parameters)" -ForegroundColor Yellow }
    }
} else {
    Write-Host "  未发现目标扩展名的本地组策略脚本文件；仍需结合 gpresult 判断域策略。" -ForegroundColor Green
}
if ($PolicyRegistryResults) {
    $PolicyRegistryResults | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\group_policy_script_registry.csv"
}
if ($PolicyRegistryErrors) {
    $PolicyRegistryErrors | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\group_policy_registry_errors.csv"
    Write-Host "  [REVIEW] 组策略注册表有 $($PolicyRegistryErrors.Count) 个子键读取失败，详见 group_policy_registry_errors.csv。" -ForegroundColor Yellow
}
$GpResultPath = "$ReportDir\gpresult.html"
& gpresult.exe /h $GpResultPath /f 2> "$ReportDir\gpresult_errors.txt"
if ($LASTEXITCODE -eq 0) {
    Write-Host "  组策略报告: $GpResultPath" -ForegroundColor Yellow
} else {
    Write-Host "  [UNSUPPORTED/ERROR] gpresult 未能生成报告，详见 gpresult_errors.txt。" -ForegroundColor Yellow
    Write-Host "  可能原因：组策略客户端未完全初始化、权限不足或主机不在域环境。" -ForegroundColor Yellow
    Write-Host "  如需刷新策略，请在证据保存并获授权后手动执行 gpupdate /force，再重新生成报告。" -ForegroundColor Yellow
    Add-CheckStatus 'GpResult' '组策略来源报告' 'INCOMPLETE' 0 1 'gpresult.html' 'gpresult.exe 执行失败'
}
if ($LASTEXITCODE -eq 0) { Add-CheckStatus 'GpResult' '组策略来源报告' 'PASS' 1 0 'gpresult.html' }
Add-CheckStatus 'GroupPolicyScripts' '组策略脚本与注册表' $(if ($PolicyScriptErrors.Count -gt 0 -or $PolicyRegistryErrors.Count -gt 0) { 'INCOMPLETE' } elseif ($PolicyScriptResults.Count -gt 0 -or @($Findings | Where-Object Category -eq 'GroupPolicyRegistry').Count -gt 0) { 'FINDING' } else { 'PASS' }) ($PolicyScriptResults.Count + $PolicyRegistryResults.Count) ($PolicyScriptErrors.Count + $PolicyRegistryErrors.Count) 'group_policy_scripts.csv, group_policy_script_registry.csv' (@($PolicyScriptErrors + @($PolicyRegistryErrors | ForEach-Object Error)) -join ' | ')
Write-Host ""

# ---------- 18. 本地账户和高权限组 ----------
Write-Host "[18] 检查本地账户、高权限组和远程桌面用户..." -ForegroundColor Yellow
$LocalUserQueryError = ''
try {
    $LocalUsers = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop | Select-Object Name, Domain, Caption, SID, Disabled, Lockout, PasswordRequired, PasswordChangeable, PasswordExpires, Status, Description, FullName)
} catch {
    $LocalUsers = @()
    $LocalUserQueryError = $_.Exception.Message
}
$LocalGroupMembers = @()
try {
    $GroupUserLinks = @(Get-CimInstance Win32_GroupUser -ErrorAction Stop)
} catch {
    $GroupUserLinks = @()
    if (-not $LocalUserQueryError) { $LocalUserQueryError = $_.Exception.Message }
}
foreach ($link in $GroupUserLinks) {
    $groupText = [string]$link.GroupComponent
    $memberText = [string]$link.PartComponent
    $groupMatch = [regex]::Match($groupText, 'Domain="([^"]+)",Name="([^"]+)"')
    $memberMatch = [regex]::Match($memberText, 'Domain="([^"]+)",Name="([^"]+)"')
    if ($groupMatch.Success -and $memberMatch.Success) {
        $LocalGroupMembers += [PSCustomObject]@{
            GroupDomain = $groupMatch.Groups[1].Value
            GroupName = $groupMatch.Groups[2].Value
            MemberDomain = $memberMatch.Groups[1].Value
            MemberName = $memberMatch.Groups[2].Value
        }
    }
}
$LocalUsers | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\local_users.csv"
$LocalGroupMembers | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\local_group_members.csv"
$UserRisks = New-Object System.Collections.Generic.List[object]
$AdminMembers = @($LocalGroupMembers | Where-Object { $_.GroupName -eq 'Administrators' -or $_.GroupName -eq '管理员' })
$RdpMembers = @($LocalGroupMembers | Where-Object { $_.GroupName -eq 'Remote Desktop Users' -or $_.GroupName -eq '远程桌面用户' })
foreach ($user in $LocalUsers) {
    $isBuiltinAdmin = [string]$user.SID -match '-500$'
    $isGuest = [string]$user.SID -match '-501$'
    $isAdminMember = @($AdminMembers | Where-Object { $_.MemberDomain -eq $user.Domain -and $_.MemberName -eq $user.Name }).Count -gt 0
    $isRdpMember = @($RdpMembers | Where-Object { $_.MemberDomain -eq $user.Domain -and $_.MemberName -eq $user.Name }).Count -gt 0
    $signals = New-Object System.Collections.Generic.List[string]
    if (-not $user.Disabled -and $isAdminMember -and -not $isBuiltinAdmin) { $signals.Add('enabled-nonbuiltin-local-admin') }
    if (-not $user.Disabled -and $isGuest) { $signals.Add('enabled-guest-account') }
    if (-not $user.Disabled -and $isRdpMember) { $signals.Add('enabled-remote-desktop-member') }
    if ($user.PasswordExpires -eq $false -and $isAdminMember) { $signals.Add('admin-password-never-expires') }
    if ($signals.Count -gt 0) {
        $risk = if ($signals | Where-Object { $_ -in @('enabled-nonbuiltin-local-admin', 'enabled-guest-account', 'admin-password-never-expires') }) { 'High' } else { 'Review' }
        $row = [PSCustomObject]@{
            AccountName = "$($user.Domain)\$($user.Name)"; Name = $user.Name; Domain = $user.Domain; SID = $user.SID
            Disabled = $user.Disabled; IsAdministratorMember = $isAdminMember; IsRemoteDesktopMember = $isRdpMember
            PasswordRequired = $user.PasswordRequired; PasswordExpires = $user.PasswordExpires
            Risk = $risk; RiskSignals = ($signals -join ';')
        }
        $UserRisks.Add($row)
        Add-Finding $risk 'User' "本地账户需核实 $($row.AccountName)" "Account=$($row.AccountName); Disabled=$($row.Disabled); Administrators=$isAdminMember; RemoteDesktopUsers=$isRdpMember; Signals=$($row.RiskSignals)"
    }
}
$UserRisks | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\user_risk.csv"
Add-CheckStatus 'LocalUsers' '本地账户和高权限组' $(if ($LocalUserQueryError -or $LocalUsers.Count -eq 0) { 'INCOMPLETE' } elseif ($UserRisks.Count -gt 0) { 'FINDING' } else { 'PASS' }) $LocalUsers.Count $(if ($LocalUserQueryError -or $LocalUsers.Count -eq 0) { 1 } else { 0 }) 'local_users.csv, local_group_members.csv, user_risk.csv' $(if ($LocalUserQueryError) { $LocalUserQueryError } elseif ($LocalUsers.Count -eq 0) { '未取得本地账户数据' } else { '' })
if ($LocalUserQueryError) {
    Write-Host "  [INCOMPLETE] 本地账户查询失败：$LocalUserQueryError" -ForegroundColor Yellow
} elseif ($LocalUsers.Count -eq 0) {
    Write-Host '  [INCOMPLETE] 未取得本地账户数据，请查看 local_users.csv 和 scan_check_status.csv。' -ForegroundColor Yellow
} elseif ($UserRisks.Count -gt 0) {
    Write-Host "  [FINDING] 已检查本地账户 $($LocalUsers.Count) 个，命中风险 $($UserRisks.Count) 个。" -ForegroundColor Yellow
    $UserRisks | Format-Table Risk, AccountName, Disabled, IsAdministratorMember, IsRemoteDesktopMember, RiskSignals -AutoSize
} else {
    Write-Host "  [PASS] 已检查本地账户 $($LocalUsers.Count) 个，未命中当前账户风险规则。" -ForegroundColor Green
}

# ---------- 19. 重点发现摘要 ----------
Write-Host "[19] 重点发现摘要..." -ForegroundColor Yellow
$CheckStatuses | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\scan_check_status.csv"
$Findings | Export-ExcelCsv -Path "$ReportDir\high_risk_findings.csv" -Headers @('Hostname','ScanId','Risk','Category','Title','Detail')
if ($Findings) {
    $CustomerActions = foreach ($finding in $Findings) {
        $guidance = Get-CustomerAction $finding
        [PSCustomObject]@{
            Priority = $guidance.Priority; Risk = $finding.Risk; Category = $finding.Category
            Finding = $finding.Title; Detail = $finding.Detail
            CustomerAction = $guidance.CustomerAction; DoNotDo = $guidance.DoNotDo
            TechnicianAction = $guidance.TechnicianAction; EvidenceFiles = $guidance.EvidenceFiles
        }
    }
    $CustomerActions | Add-ContextProperties | Export-ExcelCsv -Path "$ReportDir\customer_action_plan.csv"
    $CustomerActions | Format-List Priority, Risk, Category, Finding, CustomerAction, EvidenceFiles |
        Out-File "$ReportDir\customer_action_plan.txt" -Encoding utf8
    $Findings | ConvertTo-Json -Depth 5 | Out-File "$ReportDir\high_risk_findings.json" -Encoding utf8
    Write-Host "  结论：发现需要人工核实的风险项目，请优先处理 High，其次 Review。" -ForegroundColor Red
    $Findings | Group-Object Risk | Sort-Object Name | Format-Table Name, Count -AutoSize
    $Findings | Format-List Risk, Category, Title, Detail
    $urgentActions = @($CustomerActions | Where-Object { $_.Priority -eq 'Urgent' })
    if ($urgentActions) {
        Write-Host "  [客户行动] 存在 $($urgentActions.Count) 项紧急风险：断开该主机与互联网和非必要内网的连接，保留电源，不要重启或删除文件，并联系技术支持。" -ForegroundColor Red
    }
    Write-Host "  客户行动清单: $ReportDir\customer_action_plan.txt" -ForegroundColor Cyan
    Write-Host "  技术明细清单: $ReportDir\customer_action_plan.csv" -ForegroundColor Cyan
    Write-Host "  处置原则：先保存证据，再由技术人员确认恶意后执行隔离、禁用或删除；不要仅凭摘要自动删除。" -ForegroundColor Yellow
} else {
    Write-Host "  当前组合规则未生成重点发现；不代表主机绝对安全。" -ForegroundColor Green
}
Write-Host ""

# ---------- 扫描结束 ----------
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "  扫描完成！结束时间: $(Get-Date)" -ForegroundColor Cyan
Write-Host "  查询流程已结束；WMI 超时、模块缺失和不支持项会在上方明确标记。" -ForegroundColor Yellow
Write-Host "  未命中规则不代表没有恶意代码，请结合基线、签名、哈希、日志和 EDR 核实。" -ForegroundColor Yellow
Write-Host "  报告目录: $ReportDir" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Stop-Transcript | Out-Null
