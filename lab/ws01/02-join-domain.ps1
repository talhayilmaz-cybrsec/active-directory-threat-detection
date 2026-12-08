#Requires -RunAsAdministrator
<#
.SYNOPSIS
    WS01 build, step 2 of 2: join the lab.local domain.

.DESCRIPTION
    Verifies that a domain controller can be found, then joins the domain and
    restarts. Credentials are requested interactively and are never stored.

.NOTES
    Run on WS01 in an elevated PowerShell session, after step 1.
#>

$ErrorActionPreference = 'Stop'

$DomainName = 'lab.local'
$HostName   = 'WS01'

if ($env:COMPUTERNAME -ne $HostName) {
    throw "Hostname is '$env:COMPUTERNAME', expected '$HostName'. Run 01-configure-host.ps1 first."
}

$system = Get-CimInstance Win32_ComputerSystem
if ($system.PartOfDomain) {
    Write-Host "Already joined to '$($system.Domain)'. Nothing to do." -ForegroundColor Green
    return
}

try {
    Resolve-DnsName "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV | Out-Null
} catch {
    throw "Cannot find a domain controller for '$DomainName'. Is DC01 running?"
}

$credential = Get-Credential -UserName 'LAB\Administrator' -Message "Account used to join $DomainName"

Add-Computer -DomainName $DomainName -Credential $credential -Force
Write-Host "Joined $DomainName. Restarting in 10 seconds..." -ForegroundColor Green
Start-Sleep -Seconds 10
Restart-Computer -Force
