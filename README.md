# Active Directory Threat Detection

A home lab for detection engineering against identity-based attacks in Active
Directory. Real attacks are run against a Windows domain, the resulting
telemetry is collected with Sysmon and Windows auditing, and detections are
written as Sigma rules, deployed to Wazuh, and validated automatically.

> **Status:** In progress. Lab build and logging are complete; attack simulation is next.

## Scenario

**Assumed breach.** An attacker has already compromised an employee
workstation (WS01), for example through phishing, and uses it to attack the
domain. The goal of the project is to detect each step of that attack chain.

## Architecture

```
          VirtualBox NAT Network "ADLab"  10.10.10.0/24 (isolated)
 ┌──────────────────────────────────────────────────────────────────┐
 │  DC01   Windows Server 2025   10.10.10.10   Domain Controller     │
 │                                             AD DS + DNS           │
 │                                             domain: lab.local     │
 │  WS01   Windows 11 Enterprise 10.10.10.21   Compromised host      │
 │                                             (attack origin)       │
 │  WAZUH  Ubuntu Server 24.04   10.10.10.50   SIEM                  │
 └──────────────────────────────────────────────────────────────────┘
   DC01, WS01: Advanced Audit Policy + Sysmon + Wazuh agent ──► WAZUH
```

## Attack and detection coverage

| Technique | MITRE ATT&CK | Primary telemetry | Detection |
|---|---|---|---|
| Password spraying | T1110.003 | 4625, 4771 | Planned |
| Kerberoasting | T1558.003 | 4769 (RC4, 0x17) | Planned |
| AS-REP roasting | T1558.004 | 4768 (pre-auth type 0) | Planned |
| Suspicious account creation | T1136.002 | 4720 | Planned |
| Privileged group membership change | T1098 | 4728, 4732, 4756 | Planned |
| Lateral movement (PsExec / WMI) | T1021.002 | 4624 type 3, 7045, Sysmon 1 | Planned |
| DCSync | T1003.006 | 4662 (replication GUIDs) | Planned |

## Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Lab build: VMs, domain, users, intentional misconfigurations | Done |
| 2 | Logging: Advanced Audit Policy, PowerShell logging, Sysmon, Wazuh agents | Done |
| 3 | Attack simulation from WS01 (Atomic Red Team, PowerShell tooling) | Planned |
| 4 | Detections: Sigma rules as source of truth, Wazuh rule equivalents | Planned |
| 5 | Validation: automated attack-to-alert tests, false positive tuning, ATT&CK coverage matrix | Planned |
| 6 | Results, documentation, teardown | Planned |

## Repository layout

```
lab/           Build scripts for DC01, WS01 and the Wazuh server
logging/       Audit policy and Sysmon configuration
attacks/       Attack simulation scripts and notes
detections/
  sigma/       Sigma rules (source of truth)
  wazuh/       Wazuh rule equivalents
validation/    Automated detection tests
docs/          Write-ups and screenshots
```

## Disclaimer

Everything in this repository is intended for an isolated lab that you own.
Do not run the attack simulations against systems you are not authorized to
test.

## Author

Talha Yilmaz
