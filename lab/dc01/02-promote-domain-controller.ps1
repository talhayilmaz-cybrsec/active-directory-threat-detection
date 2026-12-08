#Requires -RunAsAdministrator
<#
.SYNOPSIS
    DC01 build, step 2 of 3: install AD DS and create the lab.local forest.

.DESCRIPTION
    Installs the Active Directory Domain Services role and DNS, then promotes
    this server to the first domain controller of a new forest.

    The Directory Services Restore Mode (DSRM) password is requested
    interactively and is never stored in this repository.

    The server restarts automatically when promotion completes. After the
    restart, sign in as LAB\Administrator and run step 3.

.NOTES
    Run on DC01 in an elevated PowerShell session, after step 1.
#>

$ErrorActionPreference = 'Stop'

$DomainName    = 'lab.local'
$NetbiosName   = 'LAB'
$ExpectedHost  = 'DC01'
$ExpectedIP    = '10.10.10.10'

# Preconditions: step 1 must have been applied
if ($env:COMPUTERNAME -ne $ExpectedHost) {
    throw "Hostname is '$env:COMPUTERNAME', expected '$ExpectedHost'. Run 01-configure-host.ps1 first."
}
$hasIP = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object IPAddress -eq $ExpectedIP
if (-not $hasIP) {
    throw "Static IP $ExpectedIP not found. Run 01-configure-host.ps1 first."
}

Write-Host 'Installing the AD DS role (this takes a few minutes)...'
Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null

Import-Module ADDSDeployment

Write-Host ''
Write-Host 'Enter a Directory Services Restore Mode (DSRM) password.' -ForegroundColor Yellow
Write-Host 'It must meet complexity rules. Save it in your password manager.' -ForegroundColor Yellow
$dsrmPassword = Read-Host -Prompt 'DSRM password' -AsSecureString

Write-Host "Promoting $ExpectedHost to the first domain controller of '$DomainName'..."
Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -InstallDns `
    -SafeModeAdministratorPassword $dsrmPassword `
    -Force
# The server restarts automatically after a successful promotion.
