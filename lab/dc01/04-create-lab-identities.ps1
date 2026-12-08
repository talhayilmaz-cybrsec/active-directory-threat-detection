#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    DC01 build, step 4: populate lab.local with users, groups and service
    accounts, including the misconfigurations the detections target.

.DESCRIPTION
    Creates an OU structure, regular users, an IT admin group, and two
    service accounts with common real-world misconfigurations:

      svc_sql     Has a Service Principal Name and allows RC4 tickets.
                  Target for Kerberoasting detection (4769, ticket type 0x17).
      svc_backup  Does not require Kerberos pre-authentication.
                  Target for AS-REP roasting detection (4768, pre-auth type 0).

    Every account gets a long random password that is never displayed or
    stored. The detections only need the attack *requests* to be logged, not
    a successful crack, so no weak passwords are planted in this repository.

    Safe to run again: existing objects are left as they are.

.NOTES
    Run on DC01 as LAB\Administrator.
#>

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domainDN   = (Get-ADDomain).DistinguishedName
$domainDns  = (Get-ADDomain).DNSRoot
$rootOU     = "OU=Lab,$domainDN"

function New-RandomPassword {
    # 32 characters from a cryptographic RNG; meets domain complexity rules
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = [Convert]::ToBase64String($bytes) + 'a1!A'
    ConvertTo-SecureString $secret -AsPlainText -Force
}

function Confirm-OU([string]$Name, [string]$Path) {
    $dn = "OU=$Name,$Path"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $false
        Write-Host "Created OU $dn"
    }
    $dn
}

function Confirm-User([string]$Sam, [string]$Given, [string]$Surname, [string]$Path, [string]$Description) {
    $user = Get-ADUser -Filter "SamAccountName -eq '$Sam'" -ErrorAction SilentlyContinue
    if (-not $user) {
        New-ADUser -SamAccountName $Sam -Name "$Given $Surname".Trim() -GivenName $Given -Surname $Surname `
            -UserPrincipalName "$Sam@$domainDns" -Path $Path -Description $Description `
            -AccountPassword (New-RandomPassword) -Enabled $true -PasswordNeverExpires $true
        Write-Host "Created user $Sam"
        $user = Get-ADUser $Sam
    }
    $user
}

# --------------------------------------------------------------------------
Write-Host '=== Organizational units ===' -ForegroundColor Cyan
if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$rootOU'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name 'Lab' -Path $domainDN -ProtectedFromAccidentalDeletion $false
    Write-Host "Created OU $rootOU"
}
$usersOU    = Confirm-OU 'Users'           $rootOU
$serviceOU  = Confirm-OU 'Service Accounts' $rootOU
$groupsOU   = Confirm-OU 'Groups'          $rootOU
$computerOU = Confirm-OU 'Workstations'    $rootOU

# --------------------------------------------------------------------------
Write-Host '=== Users ===' -ForegroundColor Cyan
$people = @(
    @{ Sam = 'jsmith';   Given = 'John';    Surname = 'Smith';    Dept = 'Finance' }
    @{ Sam = 'mgarcia';  Given = 'Maria';   Surname = 'Garcia';   Dept = 'Finance' }
    @{ Sam = 'dlee';     Given = 'David';   Surname = 'Lee';      Dept = 'Sales' }
    @{ Sam = 'akhan';    Given = 'Aisha';   Surname = 'Khan';     Dept = 'Sales' }
    @{ Sam = 'rjohnson'; Given = 'Robert';  Surname = 'Johnson';  Dept = 'HR' }
    @{ Sam = 'lchen';    Given = 'Linda';   Surname = 'Chen';     Dept = 'HR' }
    @{ Sam = 'tbrown';   Given = 'Thomas';  Surname = 'Brown';    Dept = 'IT' }
    @{ Sam = 'swilson';  Given = 'Sarah';   Surname = 'Wilson';   Dept = 'IT' }
)
foreach ($p in $people) {
    $u = Confirm-User $p.Sam $p.Given $p.Surname $usersOU "$($p.Dept) employee"
    Set-ADUser $u -Department $p.Dept
}

# --------------------------------------------------------------------------
Write-Host '=== Groups ===' -ForegroundColor Cyan
foreach ($g in 'Finance', 'Sales', 'HR', 'IT Admins') {
    if (-not (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path $groupsOU
        Write-Host "Created group $g"
    }
}
foreach ($p in $people) {
    $group = if ($p.Dept -eq 'IT') { 'IT Admins' } else { $p.Dept }
    Add-ADGroupMember -Identity $group -Members $p.Sam
}

# --------------------------------------------------------------------------
Write-Host '=== Service accounts (intentional misconfigurations) ===' -ForegroundColor Cyan

# svc_sql: SPN + RC4 allowed -> Kerberoasting detection target
$sql = Confirm-User 'svc_sql' 'SQL' 'Service' $serviceOU 'SQL Server service account'
Set-ADUser $sql -ServicePrincipalNames @{ Replace = "MSSQLSvc/ws01.$($domainDns):1433" }
# 0x1C = RC4 + AES128 + AES256 (RC4 left enabled, a common legacy setting)
Set-ADUser $sql -Replace @{ 'msDS-SupportedEncryptionTypes' = 0x1C }

# svc_backup: no Kerberos pre-authentication -> AS-REP roasting detection target
$backup = Confirm-User 'svc_backup' 'Backup' 'Service' $serviceOU 'Backup agent service account'
Set-ADAccountControl $backup -DoesNotRequirePreAuth $true

# --------------------------------------------------------------------------
Write-Host '=== Workstations OU ===' -ForegroundColor Cyan
$ws01 = Get-ADComputer -Filter "Name -eq 'WS01'" -ErrorAction SilentlyContinue
if ($ws01 -and $ws01.DistinguishedName -notlike "*$computerOU") {
    Move-ADObject $ws01 -TargetPath $computerOU
    Write-Host 'Moved WS01 to the Workstations OU'
}

# --------------------------------------------------------------------------
Write-Host ''
Write-Host '=== Verification ===' -ForegroundColor Cyan
$checks = [ordered]@{
    '8 lab users exist'                 = { @(Get-ADUser -SearchBase $usersOU -Filter *).Count -ge 8 }
    'IT Admins has 2 members'           = { @(Get-ADGroupMember 'IT Admins').Count -eq 2 }
    'svc_sql has an SPN'                = { [bool](Get-ADUser svc_sql -Properties ServicePrincipalNames).ServicePrincipalNames }
    'svc_sql allows RC4'                = { ((Get-ADUser svc_sql -Properties 'msDS-SupportedEncryptionTypes').'msDS-SupportedEncryptionTypes' -band 0x4) -ne 0 }
    'svc_backup skips pre-auth'         = { (Get-ADUser svc_backup -Properties DoesNotRequirePreAuth).DoesNotRequirePreAuth }
    'WS01 in Workstations OU'           = { (Get-ADComputer WS01).DistinguishedName -like "*$computerOU" }
}
$failed = 0
foreach ($name in $checks.Keys) {
    try   { $ok = [bool](& $checks[$name]) } catch { $ok = $false }
    if ($ok) { Write-Host "[PASS] $name" -ForegroundColor Green }
    else     { Write-Host "[FAIL] $name" -ForegroundColor Red; $failed++ }
}
Write-Host ''
if ($failed -eq 0) { Write-Host 'Lab identities are ready.' -ForegroundColor Green }
else { Write-Warning "$failed check(s) failed. Share the output to troubleshoot." }
