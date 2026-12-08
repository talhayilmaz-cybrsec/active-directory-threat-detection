#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Phase 2: turn on the telemetry the detections depend on, and ship it to Wazuh.

.DESCRIPTION
    Run once on every Windows host in the lab (DC01 and WS01). The script:
      1. Enables Advanced Audit Policy subcategories for identity attacks
         (Kerberos, logons, account and group changes, process creation,
         directory service access), forces subcategory settings to win over
         legacy policy, and enlarges the Security log.
      2. Records full command lines in 4688 and turns on PowerShell
         script block and module logging (4104, 4103).
      3. Installs Sysmon with the sysmon-modular configuration, pinned to a
         release and verified by SHA-256.
      4. Installs the Wazuh agent, enrolls it with the manager, and adds the
         Sysmon and PowerShell event channels to what it collects.
    It is safe to run again: each step updates the existing setup.

.NOTES
    Requires DC01 and WAZUH (10.10.10.50) to be running, and internet access
    through the lab NAT gateway for the downloads.
#>

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # much faster Invoke-WebRequest
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$WazuhManager   = '10.10.10.50'
$WazuhVersion   = '4.14.11-1'                 # must not be newer than the manager
$WazuhAgentMsi  = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi"
$SysmonZip      = 'https://download.sysinternals.com/files/Sysmon.zip'
# sysmon-modular (MIT, Olaf Hartong) prebuilt config, release configs-a45dedb13a43
$SysmonConfig   = 'https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig.xml'
$SysmonConfigSha256 = '64BEC37BA849C5F2934A55D2A29E7DDFAE46A30D56F7F2908D1F8A454898797E'
$WorkDir        = 'C:\ProgramData\LabSetup'
$AgentDir       = 'C:\Program Files (x86)\ossec-agent'

function Write-Step([string]$Text) { Write-Host ''; Write-Host "=== $Text ===" -ForegroundColor Cyan }

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

# --------------------------------------------------------------------------
Write-Step 'Preflight'
foreach ($port in 1514, 1515) {
    if (-not (Test-NetConnection $WazuhManager -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded) {
        throw "Wazuh manager $WazuhManager is not reachable on TCP $port. Is the WAZUH VM running?"
    }
}
Write-Host "Wazuh manager reachable on 1514/1515."

# --------------------------------------------------------------------------
Write-Step 'Advanced Audit Policy'
# Subcategory -> which results to audit. Chosen for the attacks in README.md.
$auditPolicy = [ordered]@{
    'Credential Validation'             = 'both'     # 4776 (NTLM), password spraying
    'Kerberos Authentication Service'   = 'both'     # 4768, 4771: AS-REP roasting, spraying
    'Kerberos Service Ticket Operations'= 'both'     # 4769: Kerberoasting
    'Logon'                             = 'both'     # 4624, 4625: lateral movement, spraying
    'Logoff'                            = 'success'
    'Special Logon'                     = 'success'  # 4672: admin-equivalent logons
    'Other Logon/Logoff Events'         = 'both'
    'User Account Management'           = 'both'     # 4720, 4738: account creation/changes
    'Security Group Management'         = 'both'     # 4728, 4732, 4756: privileged groups
    'Computer Account Management'       = 'both'
    'Process Creation'                  = 'success'  # 4688 with command line
    'Directory Service Access'          = 'both'     # 4662: DCSync (DC only)
    'Directory Service Changes'         = 'success'  # 5136
    'File Share'                        = 'both'     # 5140: ADMIN$/C$ access, PsExec
    'Sensitive Privilege Use'           = 'both'
    'Security System Extension'         = 'success'  # 4697: service installation
    'Audit Policy Change'               = 'both'     # 4719: defense evasion
}
foreach ($sub in $auditPolicy.Keys) {
    $failure = if ($auditPolicy[$sub] -eq 'both') { 'enable' } else { 'disable' }
    $out = & auditpol.exe /set /subcategory:"$sub" /success:enable /failure:$failure 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for '$sub': $out" }
}
Write-Host "$($auditPolicy.Count) audit subcategories enabled."

# Make subcategory settings take precedence over legacy category policy
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord

# Include the full command line in 4688 events
$auditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $auditKey -Force | Out-Null
Set-ItemProperty $auditKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

# Security log: 512 MB so attack evidence is not overwritten during tests
& wevtutil.exe sl Security /ms:536870912
Write-Host 'Command line auditing on; Security log set to 512 MB.'

# --------------------------------------------------------------------------
Write-Step 'PowerShell logging'
$psKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$psKey\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty "$psKey\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord
New-Item -Path "$psKey\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty "$psKey\ModuleLogging" -Name EnableModuleLogging -Value 1 -Type DWord
Set-ItemProperty "$psKey\ModuleLogging\ModuleNames" -Name '*' -Value '*' -Type String
& wevtutil.exe sl 'Microsoft-Windows-PowerShell/Operational' /ms:134217728
Write-Host 'Script block logging (4104) and module logging (4103) enabled.'

# --------------------------------------------------------------------------
Write-Step 'Sysmon'
$configPath = Join-Path $WorkDir 'sysmonconfig.xml'
Invoke-WebRequest -Uri $SysmonConfig -OutFile $configPath -UseBasicParsing
$hash = (Get-FileHash $configPath -Algorithm SHA256).Hash
if ($hash -ne $SysmonConfigSha256) {
    throw "Sysmon config hash mismatch. Expected $SysmonConfigSha256, got $hash."
}
Write-Host 'Sysmon config downloaded and SHA-256 verified.'

$sysmonExe = Join-Path $WorkDir 'Sysmon\Sysmon64.exe'
if (-not (Test-Path $sysmonExe)) {
    $zip = Join-Path $WorkDir 'Sysmon.zip'
    Invoke-WebRequest -Uri $SysmonZip -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath (Join-Path $WorkDir 'Sysmon') -Force
}
$signature = Get-AuthenticodeSignature $sysmonExe
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft') {
    throw "Sysmon64.exe signature is not a valid Microsoft signature ($($signature.Status))."
}

if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmonExe -c $configPath | Out-Null
    Write-Host 'Sysmon already installed: configuration updated.'
} else {
    & $sysmonExe -accepteula -i $configPath | Out-Null
    Write-Host 'Sysmon installed.'
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon returned exit code $LASTEXITCODE." }

# --------------------------------------------------------------------------
Write-Step 'Wazuh agent'
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    $msi = Join-Path $WorkDir "wazuh-agent-$WazuhVersion.msi"
    Invoke-WebRequest -Uri $WazuhAgentMsi -OutFile $msi -UseBasicParsing
    $msiArgs = @('/i', "`"$msi`"", '/qn', "WAZUH_MANAGER=$WazuhManager", "WAZUH_AGENT_NAME=$env:COMPUTERNAME")
    $proc = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw "Wazuh agent installer returned exit code $($proc.ExitCode)." }
    Write-Host "Wazuh agent $WazuhVersion installed."
} else {
    Write-Host 'Wazuh agent already installed.'
}

# Collect Sysmon and PowerShell channels in addition to the defaults
# (Security, System and Application are collected out of the box).
$confPath = Join-Path $AgentDir 'ossec.conf'
$conf = [IO.File]::ReadAllText($confPath)
$channels = @('Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational')
$added = @()
foreach ($channel in $channels) {
    if ($conf -notmatch [regex]::Escape("<location>$channel</location>")) {
        $block = "  <localfile>`r`n    <location>$channel</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n"
        $idx = $conf.LastIndexOf('</ossec_config>')
        $conf = $conf.Insert($idx, $block)
        $added += $channel
    }
}
if ($added) {
    [IO.File]::WriteAllText($confPath, $conf, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Added event channels: $($added -join ', ')"
}

Restart-Service WazuhSvc -Force
Write-Host 'Waiting for the agent to connect...'
$stateFile = Join-Path $AgentDir 'wazuh-agent.state'
# The agent keeps this file open, so read it with shared access
function Get-AgentState {
    try {
        $stream = [IO.File]::Open($stateFile, 'Open', 'Read', 'ReadWrite')
        try   { (New-Object IO.StreamReader($stream)).ReadToEnd() }
        finally { $stream.Dispose() }
    } catch { '' }
}
$deadline = (Get-Date).AddSeconds(90)
do {
    Start-Sleep -Seconds 3
    # Connected = the state file says so, or there is a live session to the manager
    $session = Get-NetTCPConnection -RemoteAddress $WazuhManager -RemotePort 1514 -State Established -ErrorAction SilentlyContinue
    $connected = [bool]$session -or ((Get-AgentState) -match "status='connected'")
} until ($connected -or (Get-Date) -ge $deadline)

# --------------------------------------------------------------------------
Write-Step 'Verification'
$checks = [ordered]@{
    'Kerberos ticket auditing on'   = { (& auditpol.exe /get /subcategory:'Kerberos Service Ticket Operations') -match 'Success and Failure' }
    'Process command line in 4688'  = { (Get-ItemProperty $auditKey).ProcessCreationIncludeCmdLine_Enabled -eq 1 }
    'Script block logging on'       = { (Get-ItemProperty "$psKey\ScriptBlockLogging").EnableScriptBlockLogging -eq 1 }
    'Sysmon service running'        = { (Get-Service Sysmon64).Status -eq 'Running' }
    'Sysmon writing events'         = { [bool](Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1) }
    'Wazuh agent service running'   = { (Get-Service WazuhSvc).Status -eq 'Running' }
    'Wazuh agent connected'         = { $connected }
}
$failed = 0
foreach ($name in $checks.Keys) {
    try   { $ok = [bool](& $checks[$name]) } catch { $ok = $false }
    if ($ok) { Write-Host "[PASS] $name" -ForegroundColor Green }
    else     { Write-Host "[FAIL] $name" -ForegroundColor Red; $failed++ }
}
Write-Host ''
if ($failed -eq 0) {
    Write-Host "$env:COMPUTERNAME is sending telemetry to Wazuh." -ForegroundColor Green
} else {
    Write-Warning "$failed check(s) failed. Share the output to troubleshoot."
}
