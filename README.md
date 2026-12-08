# Active Directory Threat Detection

A home lab for detection engineering against identity-based attacks in Active
Directory. A Windows domain sends Windows audit and Sysmon telemetry to Wazuh,
detections are written as Sigma rules with Wazuh equivalents, and each technique
is validated by generating its events in the lab and confirming the alert.

> **Status:** All seven detections are validated. Automated testing is future work.

## Scenario

**Assumed breach.** An attacker has already compromised an employee
workstation (WS01), for example through phishing, and uses it to attack the
domain. The goal of the project is to detect each step of that attack chain.

Test activity is generated with built-in Windows commands (`klist`, `runas`,
`repadmin`, `sc.exe`, CIM), not attack tools. Lateral movement runs from WS01;
the other tests run on DC01.

## Architecture

```
          VirtualBox NAT Network "ADLab"  10.10.10.0/24 (private)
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
| Password spraying | T1110.003 | 4771 (status 0x18) | Validated |
| Kerberoasting | T1558.003 | 4769 (RC4, 0x17) | Validated |
| AS-REP roasting | T1558.004 | 4768 (pre-auth type 0) | Validated |
| Suspicious account creation | T1136.002 | 4720 | Validated |
| Privileged group membership change | T1098 | 4728, 4732, 4756 | Validated |
| Lateral movement (remote service, WMI) | T1021.002, T1047 | 4697, 4688 | Validated |
| DCSync | T1003.006 | 4662 (replication GUIDs) | Validated |

## Results

### Account creation and privileged group change

Test: a disabled account was created on DC01 and added to `IT Admins`. Both rules fired within seconds.

| Rule | Level | Alert | Sigma source |
|---|---|---|---|
| 100100 | 8 | User account created | [win_security_domain_user_created.yml](detections/sigma/win_security_domain_user_created.yml) |
| 100111 | 12 | Member added to `IT Admins` | [win_security_privileged_group_member_added.yml](detections/sigma/win_security_privileged_group_member_added.yml) |

![Wazuh alerts for account creation and privileged group change](docs/screenshots/03-account-detections.webp)

Rule 100110, which matches built-in privileged groups by SID, has not been tested yet.

### Kerberoasting and AS-REP roasting

The tests generate the Kerberos events with built-in Windows commands, not roasting tools:

- **RC4 service ticket:** `svc_sql` was temporarily limited to RC4, then `klist get` requested a ticket for its SPN.
- **No pre-authentication:** `runas` requested a ticket for `svc_backup` with a wrong password.

| Rule | Level | Alert | Sigma source |
|---|---|---|---|
| 100120 | 12 | RC4 service ticket for `svc_sql` | [win_security_kerberoasting_rc4.yml](detections/sigma/win_security_kerberoasting_rc4.yml) |
| 100130 | 12 | TGT without pre-authentication for `svc_backup` | [win_security_asrep_no_preauth.yml](detections/sigma/win_security_asrep_no_preauth.yml) |

![Wazuh alerts for the Kerberos detections](docs/screenshots/04-kerberos-detections.webp)

Limitation: rule 100120 keys on RC4. A roasting attempt that requests AES tickets would not trigger it.

### Password spraying

This is a correlation rule: it fires when one source fails with a wrong password against 5 or more different accounts within 5 minutes.

Test: `runas` with a wrong password for several lab users, one after another. The alert fired on the fifth account.

| Rule | Level | Alert | Sigma source |
|---|---|---|---|
| 100140 | 5 | Wrong password for one account (building block) | [win_security_password_spray.yml](detections/sigma/win_security_password_spray.yml) |
| 100141 | 12 | Password spraying from one source | same file, correlation rule |

![Wazuh alerts for password spraying](docs/screenshots/05-password-spray-detection.webp)

Limitations: attempts spread over more than 5 minutes stay under the threshold, and only Kerberos failures (4771) are covered, not NTLM (4776).

### DCSync

Audit policy alone does not log replication requests. [Enable-ReplicationAuditing.ps1](logging/Enable-ReplicationAuditing.ps1) adds the required audit entry (SACL) on the domain root. The rule then flags replication requested by any account that is not a computer account.

Test: `repadmin /showchanges` run as `Administrator`, which uses the same replication right without extracting any secrets.

| Rule | Level | Alert | Sigma source |
|---|---|---|---|
| 100150 | 14 | Directory replication by a user account | [win_security_dcsync.yml](detections/sigma/win_security_dcsync.yml) |

![Wazuh alerts for DCSync](docs/screenshots/06-dcsync-detection.webp)

Limitations: directory sync service accounts need an exclusion, and replication performed with a compromised computer account is not flagged.

### Lateral movement

Test: from WS01, `sc.exe` created and deleted a service on DC01, then `Invoke-CimMethod` started a process there through WMI.

| Rule | Level | Alert | Sigma source |
|---|---|---|---|
| 100160 | 12 | Service installed by a user account | [win_security_service_installed_by_user.yml](detections/sigma/win_security_service_installed_by_user.yml) |
| 100161 | 10 | Process started through WMI | [win_security_wmi_process_creation.yml](detections/sigma/win_security_wmi_process_creation.yml) |

![Wazuh alerts for all validated detections](docs/screenshots/07-lateral-movement-detection.webp)

Limitation: neither event records the source host. To confirm the activity came over the network, correlate with the 4624 type 3 logon.

## Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Lab build: VMs, domain, users, intentional misconfigurations | Done |
| 2 | Logging: Advanced Audit Policy, PowerShell logging, Sysmon, Wazuh agents | Done |
| 3 | Test activity for each technique with built-in Windows commands | Done |
| 4 | Detections: Sigma rules as source of truth, Wazuh rule equivalents | Done |
| 5 | Automated attack-to-alert tests and false positive tuning | Future work |

## Repository layout

```
lab/           Build scripts for DC01, WS01 and the Wazuh server
logging/       Audit policy, Sysmon, agent and replication auditing scripts
detections/
  sigma/       Sigma rules (source of truth)
  wazuh/       Wazuh rule equivalents
docs/          Screenshots
```

## How this was built

I did the hands-on work: setting up the lab, running the tests and verifying the
alerts in Wazuh. All code in this repository (scripts and detection rules) was
written by AI.

## Disclaimer

Everything in this repository is intended for an isolated lab that you own.
Do not run the tests against systems you are not authorized to
test.

## Author

Talha Yilmaz
