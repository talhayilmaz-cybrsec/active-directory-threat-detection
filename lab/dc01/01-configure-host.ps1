#Requires -RunAsAdministrator
<#
.SYNOPSIS
    DC01 build, step 1 of 3: static IP address and hostname.

.DESCRIPTION
    A domain controller needs a fixed IP address, because every domain member
    uses it as its DNS server. This script:
      1. Finds the active network adapter.
      2. Replaces any DHCP/APIPA address with a static address.
      3. Points DNS at the VirtualBox NAT gateway (internet access for now).
      4. Renames the computer to DC01 and restarts.

    After promotion (step 2), step 3 switches DNS to the DC itself.

.NOTES
    Run on DC01 in an elevated PowerShell session.
#>

$ErrorActionPreference = 'Stop'

# Lab addressing plan (see README.md)
$IPAddress    = '10.10.10.10'
$PrefixLength = 24
$Gateway      = '10.10.10.1'               # VirtualBox NAT Network gateway
$DnsServers   = @('10.10.10.1', '1.1.1.1') # Gateway DNS proxy, public fallback
$HostName     = 'DC01'

# One time zone across the lab keeps log timestamps easy to correlate
Set-TimeZone -Id 'UTC'

$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not $nic) {
    throw 'No active network adapter found. Check the VM network settings (NAT Network: ADLab).'
}
Write-Host "Configuring adapter '$($nic.Name)' (index $($nic.ifIndex))"

# Remove the existing IPv4 configuration before assigning the static address
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false
Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false

New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress `
    -PrefixLength $PrefixLength -DefaultGateway $Gateway | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DnsServers

Write-Host "IP address: $IPAddress/$PrefixLength, gateway $Gateway, DNS $($DnsServers -join ', ')"

# Quick connectivity check (not fatal: the domain can be built without internet)
# A new address stays "Tentative" while Windows checks for duplicates, and
# sending traffic during that time fails, so wait until it is usable.
$deadline = (Get-Date).AddSeconds(20)
do {
    Start-Sleep -Seconds 1
    $state = (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -ErrorAction SilentlyContinue |
        Select-Object -First 1).AddressState
} until ($state -eq 'Preferred' -or (Get-Date) -ge $deadline)

try   { $reachable = Test-Connection -ComputerName $Gateway -Count 2 -Quiet }
catch { $reachable = $false }

if ($reachable) {
    Write-Host 'Gateway reachable.' -ForegroundColor Green
} else {
    Write-Warning 'Gateway not reachable. Verify the adapter is attached to NAT Network "ADLab".'
}

if ($env:COMPUTERNAME -ne $HostName) {
    Rename-Computer -NewName $HostName -Force
    Write-Host "Computer renamed to $HostName. Restarting in 10 seconds..." -ForegroundColor Yellow
    Start-Sleep -Seconds 10
    Restart-Computer -Force
} else {
    Write-Host "Hostname is already $HostName. No restart needed." -ForegroundColor Green
}
