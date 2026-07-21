[CmdletBinding()]
param(
    [string]$Scanner = (Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts\Invoke-WindowsIRTriage.ps1')
)

$ErrorActionPreference = 'Stop'
$script:Failures = New-Object System.Collections.Generic.List[string]
function Assert-True { param([bool]$Condition, [string]$Message); if (-not $Condition) { $script:Failures.Add($Message) } }

if (-not (Test-Path -LiteralPath $Scanner -PathType Leaf)) { throw "扫描器不存在：$Scanner" }
$source = [IO.File]::ReadAllText($Scanner, [Text.Encoding]::UTF8)
$tokens = $null
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
Assert-True ($parseErrors.Count -eq 0) '扫描器存在 PowerShell 解析错误'

$serviceCatch = $source.IndexOf('}) } catch { $ServiceQueryError')
$serviceResult = $source.IndexOf('if ($SvcResult)')
$runSection = $source.IndexOf('# ---------- 4. 扫描注册表 Run 项')
Assert-True ($serviceCatch -ge 0 -and $serviceCatch -lt $serviceResult -and $serviceResult -lt $runSection) '服务查询作用域跨越到 Run 或启动项检查'
Assert-True ($source.Contains("Add-Finding `$_.Risk 'ScheduledTask'")) '计划任务风险未加入最终发现'
Assert-True ($source.Contains("Add-CheckStatus 'ScheduledTask' '计划任务' `$(if (`$TaskResults) { 'FINDING' } else { 'PASS' })")) '计划任务风险未反映到检查状态'
Assert-True ($source -match "Get-ScheduledTask -ErrorAction Stop") '计划任务顶层查询仍会静默失败'
Assert-True ($source -match "Get-CimInstance Win32_Process -ErrorAction Stop") '进程顶层查询仍会静默失败'
Assert-True ($source -match "Get-BitsTransfer -AllUsers -ErrorAction Stop") 'BITS 顶层查询仍会静默失败'
Assert-True ($source -match '(?s)high_risk_findings\.csv.*-Headers.*if \(\$Findings\)') '空风险报告不能保证生成带表头的 high_risk_findings.csv'
Assert-True ($source.Contains('if (-not $RdpEventError) { $RdpEvents | Out-File')) 'RDP 查询错误仍可能被空结果覆盖'
Assert-True ($source -match "Add-Finding 'Review' 'GroupPolicyRegistry'") '组策略注册表风险未使用独立类别'
Assert-True ($source -match 'high-risk-task-arguments') '计划任务高危参数没有独立风险信号'
Assert-True ($source -match "Where-Object \{ \`$_.Risk -in @\('High', 'Review'\) \}") '进程 Review 未进入最终发现'
Assert-True ($source -match 'Test-IsInternalAddress') 'RDP 缺少统一的 IPv4/IPv6 内网地址判断'

$pathFunction = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-ExecutablePathFromCommandLine' }, $true)
Assert-True ($null -ne $pathFunction) '缺少服务命令行路径解析函数'
if ($pathFunction) {
    $probe = [scriptblock]::Create($pathFunction.Extent.Text + "`nGet-ExecutablePathFromCommandLine 'C:\Program Files\Vendor App\service.exe -k run'")
    $parsedPath = & $probe
    Assert-True ($parsedPath -eq 'C:\Program Files\Vendor App\service.exe') '未加引号且包含空格的服务路径解析错误'
}

$addressFunction = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-IsInternalAddress' }, $true)
Assert-True ($null -ne $addressFunction) '缺少内网地址判断函数'
if ($addressFunction) {
    $addressProbe = [scriptblock]::Create($addressFunction.Extent.Text + "`n@((Test-IsInternalAddress 'fe80::1'), (Test-IsInternalAddress 'fd00::10'), (Test-IsInternalAddress '8.8.8.8'))")
    $addressResults = @(& $addressProbe)
    Assert-True ($addressResults.Count -eq 3 -and $addressResults[0] -and $addressResults[1] -and -not $addressResults[2]) 'IPv6 内网或公网地址判断错误'
}

$taskFunction = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-TaskClassification' }, $true)
Assert-True ($null -ne $taskFunction) '缺少计划任务分类函数'
if ($taskFunction) {
    $taskProbeSource = @"
function Normalize-TaskPath { param([string]`$Path) return ([string]`$Path).ToLowerInvariant() }
$($taskFunction.Extent.Text)
`$task = [PSCustomObject]@{ TaskPath='\Fixture\' }
`$target = [PSCustomObject]@{ Path='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }
`$risk = [PSCustomObject]@{ Signals='suspicious-interpreter-or-argument'; Risk='Review'; SignatureStatus='Valid' }
(Get-TaskClassification `$task `$target '-EncodedCommand ZgBpAHgAdAB1AHIAZQA=' `$risk `$null).Classification
"@
    $taskClassification = & ([scriptblock]::Create($taskProbeSource))
    Assert-True ($taskClassification -eq 'High') '编码 PowerShell 计划任务未分类为 High'

    $systemTaskProbeSource = @"
function Normalize-TaskPath { param([string]`$Path) return ([string]`$Path).ToLowerInvariant() }
$($taskFunction.Extent.Text)
`$task = [PSCustomObject]@{ TaskPath='\Microsoft\Windows\Subscription\' }
`$target = [PSCustomObject]@{ Path='C:\Windows\System32\ClipRenew.exe' }
(Get-TaskClassification `$task `$target '-e' `$null `$null).Classification
"@
    $systemTaskClassification = & ([scriptblock]::Create($systemTaskProbeSource))
    Assert-True ($systemTaskClassification -eq 'KnownSystem') '非 PowerShell 系统任务的 -e 参数被误判为编码命令'
}

Assert-True ($source -match "ValueName -eq 'PendingFileRenameOperations'") 'PendingFileRenameOperations 缺少独立降噪逻辑'

if ($script:Failures.Count -gt 0) {
    Write-Host 'SCANNER CONTRACT: FAIL' -ForegroundColor Red
    $script:Failures | ForEach-Object { Write-Host "- $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'SCANNER CONTRACT: PASS' -ForegroundColor Green
