# 🛡️ SOC Detection Rules Library

A curated library of detection rules for Security Operations Centers (SOC), mapped to the [MITRE ATT&CK Framework](https://attack.mitre.org/). Includes rules in **Splunk SPL**, **Elastic KQL**, and **Sigma** format.

> Built and maintained by a SOC Analyst to detect real-world adversary techniques across Windows, Linux, and cloud environments.

---

## 📁 Repository Structure

```
soc-detection-rules/
├── rules/                        # Rules organized by ATT&CK tactic
│   ├── initial-access/
│   ├── execution/
│   ├── persistence/
│   ├── privilege-escalation/
│   ├── defense-evasion/
│   ├── credential-access/
│   ├── lateral-movement/
│   ├── exfiltration/
│   └── command-and-control/
├── splunk/                       # Splunk SPL queries
├── elastic/                      # Elastic KQL queries
├── sigma/                        # Sigma format rules (portable)
├── tests/                        # Test data and validation scripts
├── docs/                         # Documentation and methodology
└── MITRE-MAPPING.md              # Full ATT&CK coverage matrix
```

---

## 📊 Detection Coverage

| Tactic | Rules | Status |
|---|---|---|
| Initial Access | 4 | ✅ Active |
| Execution | 5 | ✅ Active |
| Persistence | 4 | ✅ Active |
| Privilege Escalation | 4 | ✅ Active |
| Defense Evasion | 4 | ✅ Active |
| Credential Access | 4 | ✅ Active |
| Lateral Movement | 3 | ✅ Active |
| Exfiltration | 3 | ✅ Active |
| Command & Control | 4 | ✅ Active |
| **Total** | **35** | |

---

## 🚀 Quick Start

### Using Splunk Rules

1. Open Splunk Search & Reporting
2. Navigate to `splunk/` folder, copy the `.spl` query
3. Paste into Splunk search bar
4. Save as Alert with appropriate threshold

### Using Elastic Rules

1. Open Kibana → Security → Rules
2. Click **Create New Rule** → **Custom Query**
3. Paste KQL from `elastic/` folder
4. Set severity and schedule

### Using Sigma Rules

Sigma rules can be converted to any SIEM format using `sigmac`:

```bash
# Install sigma tools
pip install sigmatools

# Convert to Splunk
sigmac -t splunk -c splunk-windows sigma/rules/lateral-movement/pass-the-hash.yml

# Convert to Elastic
sigmac -t es-qs -c ecs-windows sigma/rules/lateral-movement/pass-the-hash.yml

# Convert to QRadar
sigmac -t qradar sigma/rules/lateral-movement/pass-the-hash.yml
```

---

## 🗺️ MITRE ATT&CK Mapping

Full coverage matrix available in [MITRE-MAPPING.md](./MITRE-MAPPING.md)

---

## 🧪 Testing Rules

Each rule includes test data in `tests/` directory:

```bash
# Validate Sigma rules syntax
python tests/validate_sigma.py

# Run test against sample log data
python tests/test_rules.py --rule sigma/rules/persistence/registry-run-key.yml
```

---

## 📖 Rule Format

Every rule follows this standard header:

```yaml
title: Rule Name
id: unique-uuid
status: stable
description: What this rule detects
references:
  - https://attack.mitre.org/techniques/TXXX/
author: Your Name
date: YYYY-MM-DD
tags:
  - attack.tactic_name
  - attack.tXXX  # technique ID
logsource:
  category: process_creation
  product: windows
detection:
  ...
falsepositives:
  - Known false positive scenarios
level: medium  # low / medium / high / critical
```

---

## 🔗 References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Sigma Rules GitHub](https://github.com/SigmaHQ/sigma)
- [Splunk Security Essentials](https://splunkbase.splunk.com/app/3435/)
- [Elastic Detection Rules](https://github.com/elastic/detection-rules)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

---

## 📄 License

MIT License — free to use, modify, and distribute with attribution.
