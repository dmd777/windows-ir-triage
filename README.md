# Windows IR Triage

面向 Windows 10/11 与 Windows Server 2016+ 的只读安全初筛、持久化线索采集及人工处置建议生成工具。

**Public Beta / 公开测试版**

> 本项目用于发现需要人工核实的线索，不是杀毒软件、EDR 或感染排除证明。`PASS` 仅表示当前规则未命中；`INCOMPLETE`、`LIMITED`、`UNSUPPORTED` 必须单独核查。

## 项目状态

- 重点验证平台：Windows 10 22H2、Windows PowerShell 5.1
- 兼容目标：Windows 11、Windows Server 2016/2019/2022/2025
- 当前版本：扫描器 `4.1.1`，处置生成器 `1.0.0`
- 发布阶段：Public Beta / 公开测试版
- 许可证：MIT

稳定英文实现位于 `scripts/Invoke-WindowsIRTriage.ps1` 和 `scripts/New-WindowsIRRemediation.ps1`；中文同版本副本同时保留。英文实现不依赖中文文件名，适合 CI、自动化和非中文路径环境。

`SHA256SUMS.txt` 只列稳定英文实现，避免 Windows PowerShell 5.1 按系统代码页读取中文文件名时无法自动校验。发布时以英文实现为规范文件；中文副本由回归检查确保内容一致。

## 一、脚本用途

`一键全盘深度扫描排查v4.1.1.ps1` 用于 Windows 主机的安全初筛和现场证据采集，帮助发现可能需要技术人员处置的问题，例如：

- 可疑或伪装的进程
- 可疑服务和服务持久化
- 可疑计划任务、启动项和注册表 Run 项
- Defender 实时防护关闭或存在危险排除项
- 异常网络连接和外部 RDP 访问
- 组策略脚本、WMI 订阅和 Webshell 线索
- 启动目录、Run/RunOnce、IFEO、Hosts、代理、ADS、BITS 和高级注册表持久化线索

脚本只读扫描，**不会**自动删除文件、停止进程、禁用服务、删除计划任务、删除账号、修改注册表或修改 Defender 配置。

## 二、运行要求

- Windows 10、Windows Server 2016 或更高版本
- Windows PowerShell 5.1 或更高版本
- 必须以管理员权限运行
- 建议在需要排查的主机本地执行

## 三、运行方法

1. 右键点击 Windows PowerShell，选择“以管理员身份运行”。
2. 执行以下命令：

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
& ".\scripts\Invoke-WindowsIRTriage.ps1"
```

`-Scope Process` 只对当前 PowerShell 窗口生效，不会永久修改系统执行策略。

## 四、报告位置

每次运行会生成一个独立报告目录：

```text
C:\temp\IR_Scan_YYYYMMDD_HHMMSS\
```

在技术人员完成核实前，请不要删除、覆盖或修改该报告目录。

扫描报告可能包含主机名、用户名、域名、IP、文件路径、哈希、账户信息和事件日志。不要把原始报告、`RemediationEvidence` 或恶意样本上传到公开 GitHub Issue、Discussion、Pull Request 或其他公共平台。提交问题时必须使用合成数据，或先完成不可逆脱敏。

## 五、客户应如何看结果

脚本最终摘要和客户行动清单只关注需要处理的风险项目。

### High：高风险

`High` 表示发现高度可疑或危险的对象、行为或安全配置。例如：

- 未签名且伪装为系统程序的进程
- 以 `LocalSystem` 运行，但程序位于 Temp/AppData 等用户可写目录的服务
- 未签名进程存在异常网络连接
- Microsoft Defender 实时防护关闭
- Defender 排除系统盘、公共目录、AppData、危险进程或危险扩展名

建议操作：

```text
立即断开主机与互联网及非必要内网的连接。
保持主机开机，不要重启。
不要删除文件、卸载软件或停止服务。
将报告目录提供给技术支持或安全人员处理。
```

### Review：需核实

`Review` 表示发现异常线索，但脚本不能安全地认定其一定恶意。例如：

- AutoAdminLogon 自动登录已启用
- 启动目录中存在脚本或批处理文件
- 组策略目录中存在脚本文件
- 外部地址连接本机 RDP，但尚未确认是否为授权运维来源

建议操作：

```text
不要自行删除或禁用对象。
确认该对象是否有明确的业务、运维或软件安装来源。
如无法确认来源或用途，请将报告目录交给技术人员核实。
```

### 不作为客户风险展示的状态

以下内容只保留在技术报告中，不表示感染或安全结论：

```text
KnownSystem
KnownDefender
Info
PASS
AccessDenied
UNSUPPORTED
INCOMPLETE
```

## 六、客户行动清单

当扫描发现 `High` 或 `Review` 风险时，会生成：

```text
customer_action_plan.txt
customer_action_plan.csv
```

其中会说明：

- 发现了什么对象或行为
- 为什么需要关注
- 客户当前应该做什么
- 客户不应该做什么
- 技术人员应查看哪些证据文件

如果没有生成 `High` 或 `Review` 发现，扫描脚本不会生成客户行动清单；处置建议生成器仍会生成空的四个标准输出文件，并明确说明本次没有可处置对象。`scan_check_status.csv` 中的 `INCOMPLETE`、`UNSUPPORTED`、`LIMITED` 和查询错误仍表示检查状态，不得解释为“没有发现”。

## 七、重要报告文件

| 文件名 | 用途 |
|---|---|
| `high_risk_findings.csv` | 最终风险发现汇总 |
| `customer_action_plan.txt` | 面向客户的可读行动说明 |
| `customer_action_plan.csv` | 面向技术人员的结构化行动说明 |
| `process_risk.csv` | 可疑进程路径、签名、哈希、父进程和命令行证据 |
| `service_risk.csv` | 可疑服务配置、服务账户和目标路径证据 |
| `network_connections.csv` | 网络连接、PID、进程路径、签名和关联服务 |
| `all_scheduled_tasks.csv` | 全量计划任务及分类 |
| `scheduled_task_risk.csv` | 需要核实的计划任务 |
| `startup_items.csv` | 启动目录中的脚本、程序和快捷方式 |
| `registry_run_risk.csv` | 可疑 Run / RunOnce 注册表启动项 |
| `group_policy_scripts.csv` | 组策略脚本、参数、哈希和内容特征 |
| `rdp_activity.csv` | 外部 RDP TCP 连接 |
| `rdp_logon_events.csv` | 与外部 RDP 地址匹配的登录事件 |
| `defender_preferences.txt` | Defender 排除项和实时防护状态 |
| `scan_transcript.txt` | 本次扫描完整屏幕输出 |
| `context.json` | 主机信息、脚本路径、脚本哈希和规则版本 |

所有 CSV 报告均使用 UTF-8 BOM 编码，可直接双击使用 Windows Excel 打开，中文应正常显示。

扫描结果可能包含来自文件名、注册表值、任务参数等不可信来源的原始文本。为保持取证完整性，脚本不会改写这些值。使用 Excel 查看来源未知的 CSV 时，请保持受保护视图，不要启用外部内容、数据连接或公式链接；更稳妥的方式是先用文本编辑器检查，或通过 Excel“从文本/CSV”导入为文本列。

`high_risk_findings.csv` 是扫描器与处置生成器之间的核心契约。文件损坏、缺少 `Risk`、`Category`、`Title`、`Detail` 字段或无法解析时，处置生成器会明确报错并停止，不会把解析失败解释为“没有风险”。可选明细 CSV 解析失败时，客户说明会显示报告降级提示。

## 八、常见发现说明

### 可疑进程

示例：

```text
w0rdpad.exe
NotSigned
system-name-masquerade
```

这类结果可能表示程序正在伪装为 Windows 系统组件。应保留其文件路径、SHA-256、父进程、命令行和网络连接证据，不要在证据保存前删除文件。

### 可疑服务

示例：

```text
LocalSystem + AppData/Temp 路径 + 目标文件不存在
```

这可能表示恶意服务持久化，也可能是残留的软件服务。技术人员应先确认服务用途和安装来源，再决定是否禁用、删除服务及关联文件。

### Defender 防护关闭或危险排除项

示例：

```text
DisableRealtimeMonitoring = True
ExclusionPath = C:\
ExclusionPath = C:\Users\Public
ExclusionProcess = powershell.exe
ExclusionExtension = .exe
```

不要自行卸载安全软件。应先确认是否由企业策略、第三方杀毒软件或受管安全产品控制；没有合理原因时，应由技术人员恢复保护并移除危险排除项。

### 外部 RDP 连接

外部地址连接 TCP 3389 是线索，不等于已发生未授权登录。应确认该地址是否为授权堡垒机、VPN 或运维出口。技术人员应结合 Security 日志中的 `4624` 和 `LogonType 10` 进一步判断。

### 组策略脚本

发现组策略目录中的脚本，不代表该脚本一定恶意或一定已执行。需要检查脚本内容、参数、策略引用和业务归属。若由域策略下发，应从正确的域策略来源处移除，不能只删除本地副本。

组策略注册表参数使用独立的 `GroupPolicyRegistry` 对象。扫描器会把 `HKEY_LOCAL_MACHINE` 等原生注册表路径转换成 PowerShell Provider 路径，处置生成器只生成具体值证据和策略来源核实，不生成文件删除或猜测性的注册表删除命令。

## 九、扫描范围与资源限制

为了避免对生产主机造成过高负载，部分检查设置了资源上限：

- ADS：仅扫描部分高风险目录，最大深度 `2`，最多 `10,000` 个文件，最长 `120` 秒
- Web 脚本：自动发现 IIS 配置目录并结合默认目录，最大深度 `8`，每个目录最多检查 `20,000` 个候选脚本
- 大型 Web 脚本：读取文件头和文件尾，总读取量最多 `512KB`
- WMI 订阅查询：默认超时 `30` 秒

技术状态和扫描限制会保留在 `scan_check_status.csv` 中，但不属于客户风险结论。

## 十、不要直接执行的操作

不要仅凭本报告直接：

- 删除文件
- 停止或删除服务
- 删除计划任务
- 删除本地或域账号
- 修改注册表
- 卸载或禁用 Microsoft Defender、EDR、杀毒软件
- 在高风险进程仍运行时重启主机

脚本用于识别风险线索和保留证据。是否隔离、删除、禁用或修改配置，应由技术人员结合业务归属和完整证据确认后决定。

## 十一、生成处置建议和命令

目录中另有一个独立脚本：

```text
一键生成处置建议v1.0.ps1
```

它读取扫描报告目录，并生成中文处置流程及 PowerShell 命令。它不会执行任何生成的命令，也不会修改目标主机。

### 使用方法

以管理员身份打开 PowerShell，执行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
& ".\scripts\New-WindowsIRRemediation.ps1" `
    -ScanReportDir "C:\temp\IR_Scan_YYYYMMDD_HHMMSS"
```

默认输入模式为 `ScanReport`，必须传入包含 `high_risk_findings.csv` 的原始扫描报告目录。不要把 `Remediation` 输出目录当作扫描报告目录。

也可以指定处置建议输出目录：

```powershell
& ".\scripts\New-WindowsIRRemediation.ps1" `
    -ScanReportDir "C:\temp\IR_Scan_YYYYMMDD_HHMMSS" `
    -OutputDir "C:\temp\IR_Remediation_YYYYMMDD_HHMMSS"
```

### 生成的文件

```text
客户处置说明.txt
证据采集命令.ps1
确认后处置命令.ps1
处置对象清单.csv
```

`客户处置说明.txt` 按扫描结果逐个对象给出三步：

- 发现了什么问题
- 为什么需要关注
- 第 1 步：执行该对象的证据采集命令
- 第 2 步：确认异常后执行该对象的处置命令
- 第 3 步：重新执行核实命令确认处置结果

`证据采集命令.ps1` 只包含：

- 证据保存命令
- 对象核实命令

对象型查询、计划任务 XML、组策略报告、样本复制结果和错误流均保存到 `RemediationEvidence` 下的对象专属文件。启动项、Run/RunOnce、IFEO、Webshell、ADS、BITS 和高级注册表证据会按具体对象筛选，不会默认把整张报告重复写入每个对象文件。

`确认后处置命令.ps1` 只包含确认后的处置建议：

- 停止、禁用或删除命令默认全部注释
- Defender 实时防护恢复和实际扫描发现的排除项移除命令
- 需要技术人员核实后手工取消注释的命令

对于确认存在未授权 RDP 成功登录的 `High` 对象，处置文件会先生成默认注释的 `New-NetFirewallRule` IP 封堵命令，再生成默认注释的 `logoff <SessionId>`。只有确认该 IP 未授权后才可以按顺序取消注释。RDP `Review` 仅有 TCP 连接证据，不生成封堵或 `logoff` 命令。

如果原始扫描报告已经丢失，但仍有处置对象摘要，可以显式使用摘要模式：

```powershell
& ".\scripts\New-WindowsIRRemediation.ps1" `
    -InputMode ObjectList `
    -ObjectListPath "C:\temp\IR_Scan_YYYYMMDD_HHMMSS\Remediation\处置对象清单.csv" `
    -OutputDir "C:\temp\IR_ObjectList_Remediation"
```

摘要模式会明确标记原始扫描明细不完整。缺少完整 CSV 时只生成安全核实命令，不会猜测进程 PID、服务路径或 Defender 排除项，也不会自动生成基于缺失字段的清理命令。

扫描脚本还会生成本地账户相关报告：

```text
local_users.csv
local_group_members.csv
user_risk.csv
```

处置生成器只针对 `user_risk.csv` 中已经形成 `High` 或 `Review` 发现的账户生成命令，不会把所有本地账户都当作风险。账户处置默认只生成禁用命令，不生成直接删除账户命令。

### 重要安全说明

处置建议脚本只生成命令，不执行命令。破坏性命令只会出现在 `确认后处置命令.ps1`，并且默认全部注释：

```powershell
Stop-Process
Remove-Item
sc.exe stop
sc.exe delete
Disable-ScheduledTask
Unregister-ScheduledTask
Set-MpPreference
Remove-MpPreference
```

这些命令只是文本内容。执行前必须确认：

1. 扫描对象确实属于恶意程序或未授权配置。
2. 已保存哈希、配置、任务 XML、命令行和日志等证据。

## 十二、运行本地回归测试

项目目录中的 `tests` 文件夹包含固定模拟报告和处置生成器回归脚本：

```text
tests\New-RemediationFixture.ps1
tests\Invoke-RemediationRegression.ps1
tests\Invoke-ScannerContractRegression.ps1
```

以管理员身份或普通 PowerShell 均可运行。该测试只在临时目录生成模拟 CSV，不扫描主机，不执行任何生成的处置命令：

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
& ".\tests\Invoke-RemediationRegression.ps1" `
    -Root "C:\temp\IR_Remediation_Regression"

& ".\tests\Invoke-ScannerContractRegression.ps1"
```

通过时输出：

```text
REGRESSION: PASS
SCANNER CONTRACT: PASS
```

处置回归覆盖完整报告、空报告、损坏核心 CSV、重复外部 RDP 连接、RDP `Review`、RDP 成功登录 `High`、进程和网络对象合并、同名计划任务路径匹配、服务注册表证据、Defender 空排除项、组策略注册表路径转换与对象分流，以及破坏性命令默认注释检查。扫描器契约回归覆盖服务查询作用域、计划任务风险汇总、编码 PowerShell 参数、进程 `Review`、空风险 CSV、RDP 错误证据、IPv4/IPv6 内网识别、顶层查询状态和未加引号服务路径解析。每次修改扫描脚本或处置生成器后，先运行两项本地回归，再进行真实主机扫描。

测试标准详见：

```text
测试矩阵与验收基线v1.0.md
```

证据采集命令会把关键查询结果保存到扫描报告目录下的 `RemediationEvidence` 子目录，每个处置对象使用独立文件，例如：

```text
R-001_hash.txt
R-002_service_qc.txt
R-003_defender_preferences.txt
R-005_rdp_events.txt
```

这样即使关闭 PowerShell 窗口，查询结果仍保留在报告目录中。扫描脚本和处置建议生成器都不会执行防火墙、注销会话、停止进程、删除文件或修改安全配置的命令。

证据命令会将成功输出和错误输出一并保存。如果因为权限不足、事件日志不可用或系统缺少命令导致查询失败，对应证据文件中会保留错误信息，不能把空文件误认为“没有发现”。

客户不应直接复制执行全部命令。建议先阅读 `客户处置说明.txt`，再将整个输出目录交给技术人员复核。
