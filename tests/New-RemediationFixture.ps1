[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputRoot
)

$ErrorActionPreference = 'Stop'
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null

function Write-Utf8BomCsv {
    param([string]$Path, [object[]]$Rows, [string[]]$Headers)
    $utf8 = New-Object Text.UTF8Encoding($true)
    if ($Rows.Count -gt 0) {
        $text = ($Rows | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
    } else {
        $text = (($Headers | ForEach-Object { '"' + $_.Replace('"', '""') + '"' }) -join ',')
    }
    [IO.File]::WriteAllText($Path, $text + [Environment]::NewLine, $utf8)
}

function New-Report {
    param([string]$Name, [object[]]$Findings, [object[]]$NetworkRows, [object[]]$DefenderRows, [object[]]$ProcessRows)
    $dir = Join-Path $OutputRoot $Name
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Write-Utf8BomCsv (Join-Path $dir 'high_risk_findings.csv') $Findings @('Hostname','ScanId','Risk','Category','Title','Detail')
    if ($NetworkRows) { Write-Utf8BomCsv (Join-Path $dir 'network_connections.csv') $NetworkRows @('RemoteAddress','LocalAddress','LocalPort','RemotePort','State','PID','ProcessName','ProcessPath','Risk') }
    if ($DefenderRows) { Write-Utf8BomCsv (Join-Path $dir 'defender_exclusions.csv') $DefenderRows @('Type','Value') }
    if ($ProcessRows) { Write-Utf8BomCsv (Join-Path $dir 'process_risk.csv') $ProcessRows @('Path','PID','ProcessName','SignatureStatus','Risk') }
    $startup = [PSCustomObject]@{ FullName='C:\Users\Public\Startup\RunWallpaperSetup.cmd'; Extension='.cmd'; TargetPath='C:\Users\Public\Startup\RunWallpaperSetup.cmd'; Arguments=''; Risk='Review'; SignatureStatus='NotApplicable' }
    Write-Utf8BomCsv (Join-Path $dir 'startup_items.csv') @($startup) @('FullName','Extension','TargetPath','Arguments','Risk','SignatureStatus')
    $advanced = [PSCustomObject]@{ RegistryPath='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; ValueName='BootShell'; ValueData='bad.exe' }
    Write-Utf8BomCsv (Join-Path $dir 'advanced_registry.csv') @($advanced) @('RegistryPath','ValueName','ValueData')
    $policyRegistry = [PSCustomObject]@{ RegistryPath='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup\0\0'; ValueName='Parameters'; ValueData='-enc fixture'; ParameterRiskSignals='-enc'; Status='OK' }
    Write-Utf8BomCsv (Join-Path $dir 'group_policy_script_registry.csv') @($policyRegistry) @('RegistryPath','ValueName','ValueData','ParameterRiskSignals','Status')
    $ifeoRows = @(
        [PSCustomObject]@{ Image='osppsvc.exe'; RegistryPath='Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\osppsvc.exe'; GlobalFlag='256'; VerifierDlls='SppExtComObjHook.dll' },
        [PSCustomObject]@{ Image='osppsvc.exe'; RegistryPath='Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\osppsvc.exe'; GlobalFlag='256'; VerifierDlls='SppExtComObjHook.dll' }
    )
    Write-Utf8BomCsv (Join-Path $dir 'ifeo_risk.csv') $ifeoRows @('Image','RegistryPath','GlobalFlag','VerifierDlls')
    $taskRows = @(
        [PSCustomObject]@{ TaskName='DuplicateTask'; TaskPath='\VendorA\'; ExpandedExecute='C:\Windows\System32\cmd.exe'; Arguments='/c benign.cmd'; Risk='Review'; RiskReasons='fixture-a' },
        [PSCustomObject]@{ TaskName='DuplicateTask'; TaskPath='\VendorB\'; ExpandedExecute='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Arguments='-EncodedCommand ZgBpAHgAdAB1AHIAZQA='; Risk='High'; RiskReasons='high-risk-task-arguments' }
    )
    Write-Utf8BomCsv (Join-Path $dir 'scheduled_task_risk.csv') $taskRows @('TaskName','TaskPath','ExpandedExecute','Arguments','Risk','RiskReasons')
    return $dir
}

$base = @{ Hostname = 'FIXTURE-HOST'; ScanId = 'FIXTURE-001' }
$rdpReview = [PSCustomObject]($base + @{ Risk='Review'; Category='RDP'; Title='外部 RDP 连接需要核实'; Detail='仅发现外部 TCP 连接，未据此判断登录成功：203.0.113.217 -> 10.0.10.4:3389; PID=968' })
$rdpReviewDuplicate = [PSCustomObject]($base + @{ Risk='Review'; Category='RDP'; Title='外部 RDP 连接需要核实'; Detail=$rdpReview.Detail })
$rdpHigh = [PSCustomObject]($base + @{ Risk='High'; Category='RDP'; Title='外部 RDP 存在成功登录证据'; Detail='外部地址=198.51.100.69；匹配 EventId=4624、LogonType=10。' })
$process = [PSCustomObject]($base + @{ Risk='High'; Category='Process'; Title='高风险进程 w0rdpad.exe'; Detail='C:\Program Files\windows nt\accessories\w0rdpad.exe; PID=5136; SHA256=FIXTUREHASH; unsigned-process' })
$network = [PSCustomObject]($base + @{ Risk='High'; Category='Network'; Title='高风险网络连接 w0rdpad.exe PID=5136'; Detail='10.0.10.4:50062 -> 192.0.2.54:8897; unsigned-process'; })
$service = [PSCustomObject]($base + @{ Risk='High'; Category='Service'; Title='需重点核实服务 server power'; Detail='Path=C:\Users\TESTUSER\AppData\Local\Temp\artifact.exe; StartName=LocalSystem' })
$defender = [PSCustomObject]($base + @{ Risk='High'; Category='Defender'; Title='Microsoft Defender 防护配置异常'; Detail='排除路径=C:\；该位置可能使攻击者文件绕过实时扫描。' })
$auth = [PSCustomObject]($base + @{ Risk='Review'; Category='Authentication'; Title='AutoAdminLogon 已启用'; Detail='DefaultUserName=TESTUSER; DefaultPasswordPresent=False' })
$policy = [PSCustomObject]($base + @{ Risk='Review'; Category='GroupPolicy'; Title='组策略脚本需核实 C:\Windows\System32\GroupPolicy\flag.bat'; Detail='Scope=LocalPolicyRoot; Type=PolicyScript' })

$networkRow = [PSCustomObject]@{ RemoteAddress='192.0.2.54'; LocalAddress='10.0.10.4'; LocalPort='50062'; RemotePort='8897'; State='Established'; PID='5136'; ProcessName='w0rdpad.exe'; ProcessPath='C:\Program Files\windows nt\accessories\w0rdpad.exe'; Risk='High' }
$processRow = [PSCustomObject]@{ Path='C:\Program Files\windows nt\accessories\w0rdpad.exe'; PID='5136'; ProcessName='w0rdpad.exe'; SignatureStatus='NotSigned'; Risk='High' }
$defenderRows = @([PSCustomObject]@{ Type='Path'; Value='C:\' }, [PSCustomObject]@{ Type='Process'; Value='' }, [PSCustomObject]@{ Type='Extension'; Value='' })
$startupFinding = [PSCustomObject]($base + @{ Risk='Review'; Category='Startup'; Title='启动目录项目需核实 C:\Users\Public\Startup\RunWallpaperSetup.cmd'; Detail='TargetPath=C:\Users\Public\Startup\RunWallpaperSetup.cmd; Arguments=; Risk=Review; SignatureStatus=NotApplicable' })
$advancedFinding = [PSCustomObject]($base + @{ Risk='Review'; Category='AdvancedRegistry'; Title='高级注册表值需核实 BootShell'; Detail='RegistryPath=HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon; ValueData=bad.exe' })
$policyRegistryFinding = [PSCustomObject]($base + @{ Risk='Review'; Category='GroupPolicyRegistry'; Title='组策略注册表参数包含高风险命令特征'; Detail='RegistryPath=HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup\0\0; ValueName=Parameters; Signals=-enc' })
$taskFinding = [PSCustomObject]($base + @{ Risk='High'; Category='ScheduledTask'; Title='计划任务需核实 DuplicateTask'; Detail='TaskPath=\VendorB\; Execute=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe; Arguments=-EncodedCommand ZgBpAHgAdAB1AHIAZQA=; Signals=high-risk-task-arguments' })
$ifeo64Finding = [PSCustomObject]($base + @{ Risk='Review'; Category='IFEO'; Title='IFEO 映像劫持需核实 osppsvc.exe'; Detail='RegistryPath=Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\osppsvc.exe; GlobalFlag=256; VerifierDlls=SppExtComObjHook.dll' })
$ifeo32Finding = [PSCustomObject]($base + @{ Risk='Review'; Category='IFEO'; Title='IFEO 映像劫持需核实 osppsvc.exe'; Detail='RegistryPath=Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\osppsvc.exe; GlobalFlag=256; VerifierDlls=SppExtComObjHook.dll' })
$all = @($rdpReview, $rdpReviewDuplicate, $rdpHigh, $process, $network, $service, $defender, $auth, $policy, $startupFinding, $advancedFinding, $policyRegistryFinding, $taskFinding, $ifeo64Finding, $ifeo32Finding)
$full = New-Report 'full' $all @($networkRow) $defenderRows @($processRow)
$reviewOnly = New-Report 'rdp-review-only' @($rdpReview, $rdpReviewDuplicate) @([PSCustomObject]@{ RemoteAddress='203.0.113.217'; LocalAddress='10.0.10.4'; LocalPort='3389'; RemotePort='53100'; State='Established'; PID='968'; ProcessName='svchost.exe'; ProcessPath='C:\Windows\System32\svchost.exe'; Risk='Review' }) @()
$empty = Join-Path $OutputRoot 'empty'
New-Item -ItemType Directory -Path $empty -Force | Out-Null
Write-Utf8BomCsv (Join-Path $empty 'high_risk_findings.csv') @() @('Hostname','ScanId','Risk','Category','Title','Detail')

[PSCustomObject]@{ Full = $full; ReviewOnly = $reviewOnly; Empty = $empty } | ConvertTo-Json | Write-Output
