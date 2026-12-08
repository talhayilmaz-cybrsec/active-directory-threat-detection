#Requires -RunAsAdministrator
<#
.SYNOPSIS
    WS01 build, step 1 of 2: time zone, static IP address and hostname.

.DESCRIPTION
    Prepares the workstation for joining the domain:
      1. Sets the time zone to UTC so log timestamps match across the lab.
      2. Assigns a static address and uses DC01 as the only DNS server.
      3. Checks that DC01 is reachable and that the domain resolves.
      4. Renames the computer to WS01 and restarts, if needed.

.NOTES
    Run on WS01 in an elevated PowerShell session. DC01 must be running, and
    the VM must be attached to the NAT Network "ADLab".
#>

$ErrorActionPreference = 'Stop'

# Lab addressing plan (see README.md)
$IPAddress    = '10.10.10.21'
$PrefixLength = 24
$Gateway      = '10.10.10.1'
$DnsServer    = '10.10.10.10'   # DC01: required to locate the domain
$DomainName   = 'lab.local'
$HostName     = 'WS01'

Set-TimeZone -Id 'UTC'

$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not $nic) {
    throw 'No active network adapter found. Check the VM network settings (NAT Network: ADLab).'
}
Write-Host "Configuring adapter '$($nic.Name)' (index $($nic.ifIndex))"

# Remove the existing IPv4 configuration before assigning the static address
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false
Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false

New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress `
    -PrefixLength $PrefixLength -DefaultGateway $Gateway | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DnsServer

# A new address stays "Tentative" while Windows checks for duplicates
$deadline = (Get-Date).AddSeconds(20)
do {
    Start-Sleep -Seconds 1
    $state = (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -ErrorAction SilentlyContinue |
        Select-Object -First 1).AddressState
} until ($state -eq 'Preferred' -or (Get-Date) -ge $deadline)

Write-Host "IP address: $IPAddress/$PrefixLength, gateway $Gateway, DNS $DnsServer"
Write-Host ''
Write-Host '--- Connectivity checks ---'

$checks = [ordered]@{
    'DC01 LDAP port reachable'     = { (Test-NetConnection $DnsServer -Port 389 -WarningAction SilentlyContinue).TcpTestSucceeded }
    'Domain SRV record resolves'   = { [bool](Resolve-DnsName "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV) }
    'Internet DNS resolves'        = { [bool](Resolve-DnsName 'github.com' -Type A) }
}
foreach ($name in $checks.Keys) {
    try   { $ok = & $checks[$name] } catch { $ok = $false }
    if ($ok) { Write-Host "[PASS] $name" -ForegroundColor Green }
    else     { Write-Host "[FAIL] $name" -ForegroundColor Red }
}

Write-Host ''
if ($env:COMPUTERNAME -ne $HostName) {
    Rename-Computer -NewName $HostName -Force
    Write-Host "Computer renamed to $HostName. Restarting in 10 seconds..." -ForegroundColor Yellow
    Start-Sleep -Seconds 10
    Restart-Computer -Force
} else {
    Write-Host "Hostname is already $HostName. No restart needed." -ForegroundColor Green
}
