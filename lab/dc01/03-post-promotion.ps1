#Requires -RunAsAdministrator
<#
.SYNOPSIS
    DC01 build, step 3 of 3: DNS settings after promotion and health checks.

.DESCRIPTION
    A domain controller must use itself for DNS so that domain records
    (SRV records for Kerberos and LDAP) resolve. Internet names are sent on to
    forwarders. The script then verifies that the domain is healthy.

.NOTES
    Run on DC01 as LAB\Administrator, after the restart that follows step 2.
#>

$ErrorActionPreference = 'Stop'

$DomainName = 'lab.local'
$Forwarders = @('10.10.10.1', '1.1.1.1')

$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '127.0.0.1'
Set-DnsServerForwarder -IPAddress $Forwarders
Write-Host "DNS client set to 127.0.0.1; forwarders: $($Forwarders -join ', ')"

Write-Host ''
Write-Host '--- Health checks ---'

$checks = [ordered]@{
    'AD DS service running'        = { (Get-Service NTDS).Status -eq 'Running' }
    'DNS service running'          = { (Get-Service DNS).Status -eq 'Running' }
    'Domain reachable'             = { (Get-ADDomain).DNSRoot -eq $DomainName }
    'LDAP SRV record resolves'     = { [bool](Resolve-DnsName "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV) }
    'Kerberos SRV record resolves' = { [bool](Resolve-DnsName "_kerberos._tcp.$DomainName" -Type SRV) }
    'Internet DNS resolves'        = { [bool](Resolve-DnsName 'github.com' -Type A) }
}

$failed = 0
foreach ($name in $checks.Keys) {
    try   { $ok = & $checks[$name] } catch { $ok = $false }
    if ($ok) { Write-Host "[PASS] $name" -ForegroundColor Green }
    else     { Write-Host "[FAIL] $name" -ForegroundColor Red; $failed++ }
}

Write-Host ''
if ($failed -eq 0) {
    Write-Host "DC01 is ready. Domain: $DomainName" -ForegroundColor Green
} else {
    Write-Warning "$failed check(s) failed. Share the output to troubleshoot."
}
