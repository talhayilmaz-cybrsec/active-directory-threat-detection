#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Audit the use of directory replication rights, needed to detect DCSync.

.DESCRIPTION
    Audit policy alone does not log replication requests. The domain root also
    needs an audit entry (SACL). This adds a success audit entry for Everyone on
    the three replication extended rights, so each use is logged as event 4662.
    It changes auditing only, not permissions. Safe to run again.

.NOTES
    Run on DC01 as LAB\Administrator, after Enable-EndpointLogging.ps1.
#>

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$path     = "AD:\$((Get-ADDomain).DistinguishedName)"
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$rights   = [ordered]@{
    'DS-Replication-Get-Changes'                 = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    'DS-Replication-Get-Changes-All'             = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    'DS-Replication-Get-Changes-In-Filtered-Set' = [guid]'89e95b76-444d-4c62-991a-0facbeda640c'
}

function Get-AuditedRightIds {
    (Get-Acl -Path $path -Audit).GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -eq $everyone } |
        ForEach-Object { $_.ObjectType }
}

$existing = @(Get-AuditedRightIds)
$acl      = Get-Acl -Path $path -Audit
$added    = 0
foreach ($name in $rights.Keys) {
    if ($existing -notcontains $rights[$name]) {
        $rule = New-Object DirectoryServices.ActiveDirectoryAuditRule(
            $everyone,
            [DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
            [Security.AccessControl.AuditFlags]::Success,
            $rights[$name])
        $acl.AddAuditRule($rule)
        $added++
    }
}
if ($added) { Set-Acl -Path $path -AclObject $acl }
Write-Host "Audit entries added: $added"

Write-Host ''
Write-Host '=== Verification ===' -ForegroundColor Cyan
$now = @(Get-AuditedRightIds)
foreach ($name in $rights.Keys) {
    if ($now -contains $rights[$name]) { Write-Host "[PASS] $name is audited" -ForegroundColor Green }
    else                               { Write-Host "[FAIL] $name is not audited" -ForegroundColor Red }
}
