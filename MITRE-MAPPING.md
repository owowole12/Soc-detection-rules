# MITRE ATT&CK Detection Coverage Matrix

> Last updated: 2024  
> Total rules: 35 | Coverage: 9 Tactics | 25 Techniques

Legend: ✅ Covered | ⚠️ Partial | ❌ Not Covered

---

## TA0001 — Initial Access

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1566.001 | Phishing: Spearphishing Attachment | ✅ | ✅ | ✅ | High |
| T1566.002 | Phishing: Spearphishing Link | ✅ | ✅ | ✅ | High |
| T1190 | Exploit Public-Facing Application | ✅ | ✅ | ✅ | Critical |
| T1078 | Valid Accounts (Brute Force) | ✅ | ✅ | ✅ | High |

---

## TA0002 — Execution

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1059.001 | PowerShell Execution | ✅ | ✅ | ✅ | High |
| T1059.003 | Windows Command Shell | ✅ | ✅ | ✅ | Medium |
| T1059.006 | Python Execution | ✅ | ✅ | ✅ | Medium |
| T1053.005 | Scheduled Task | ✅ | ✅ | ✅ | High |
| T1204.002 | Malicious File Execution | ✅ | ✅ | ✅ | Critical |

---

## TA0003 — Persistence

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1547.001 | Registry Run Keys | ✅ | ✅ | ✅ | High |
| T1053.005 | Scheduled Task Creation | ✅ | ✅ | ✅ | High |
| T1136.001 | Local Account Creation | ✅ | ✅ | ✅ | Critical |
| T1543.003 | Windows Service Creation | ✅ | ✅ | ✅ | High |

---

## TA0004 — Privilege Escalation

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1055 | Process Injection | ✅ | ✅ | ✅ | Critical |
| T1548.002 | UAC Bypass | ✅ | ✅ | ✅ | High |
| T1134 | Access Token Manipulation | ✅ | ✅ | ✅ | High |
| T1068 | Exploitation for Privilege Escalation | ⚠️ | ⚠️ | ✅ | Critical |

---

## TA0005 — Defense Evasion

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1070.001 | Clear Windows Event Logs | ✅ | ✅ | ✅ | Critical |
| T1562.001 | Disable Security Tools | ✅ | ✅ | ✅ | Critical |
| T1036.005 | Masquerading (renamed binaries) | ✅ | ✅ | ✅ | High |
| T1027 | Obfuscated Files or Information | ⚠️ | ✅ | ✅ | High |

---

## TA0006 — Credential Access

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1003.001 | LSASS Memory Dump | ✅ | ✅ | ✅ | Critical |
| T1110.001 | Brute Force: Password Guessing | ✅ | ✅ | ✅ | High |
| T1555 | Credentials from Password Stores | ✅ | ✅ | ✅ | High |
| T1558.003 | Kerberoasting | ✅ | ✅ | ✅ | Critical |

---

## TA0008 — Lateral Movement

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1550.002 | Pass the Hash | ✅ | ✅ | ✅ | Critical |
| T1021.001 | Remote Desktop Protocol (RDP) | ✅ | ✅ | ✅ | High |
| T1021.002 | SMB/Windows Admin Shares | ✅ | ✅ | ✅ | High |

---

## TA0010 — Exfiltration

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1041 | Exfiltration Over C2 Channel | ✅ | ✅ | ✅ | Critical |
| T1048.003 | Exfiltration Over DNS | ✅ | ✅ | ✅ | High |
| T1567.002 | Exfiltration to Cloud Storage | ✅ | ✅ | ✅ | High |

---

## TA0011 — Command & Control

| Technique ID | Technique Name | Splunk | Elastic | Sigma | Severity |
|---|---|---|---|---|---|
| T1071.001 | Web Protocols (HTTP/S C2) | ✅ | ✅ | ✅ | High |
| T1071.004 | DNS Tunnelling | ✅ | ✅ | ✅ | High |
| T1095 | Non-Application Layer Protocol | ✅ | ✅ | ✅ | High |
| T1102 | Web Service (C2 via Legit Sites) | ⚠️ | ✅ | ✅ | Medium |

---

## Gap Analysis

| Priority | Technique | Reason |
|---|---|---|
| High | T1068 Exploit Priv Esc | Needs kernel log source |
| Medium | T1027 Obfuscation | Pattern-based, high FP rate |
| Medium | T1102 Web Service C2 | Needs proxy log enrichment |
