# Threat Detection & Incident Triage Lab

A home Security Operations Center (SOC) lab environment for practicing endpoint threat detection, log analysis, and incident triage workflows. Built to simulate real-world attacker behavior in a controlled setting and detect it using industry-standard tooling.

---

## Overview

This lab simulates a small enterprise endpoint environment using a Windows VM instrumented with Sysmon and forwarding logs to Splunk Free. Attacker activity is safely simulated to test detection coverage, and all findings are mapped to the MITRE ATT&CK framework.

**Skills demonstrated:**
- SIEM deployment and log ingestion (Splunk)
- Endpoint telemetry collection (Sysmon)
- Threat detection rule authoring (SPL / Sigma)
- MITRE ATT&CK mapping
- Incident triage and documentation

---

## Lab Architecture

```
┌─────────────────────┐        ┌──────────────────────┐
│   Windows 10 VM     │        │    Splunk Free        │
│   (Endpoint)        │──────► │    (SIEM)             │
│   + Sysmon v15      │  logs  │    Port 8000          │
└─────────────────────┘        └──────────────────────┘
         │
         │ simulate
         ▼
┌─────────────────────┐
│  Attack Simulation  │
│  Scripts (Python)   │
│  Safe / No Malware  │
└─────────────────────┘
```

---

## Tools & Technologies

| Tool | Purpose |
|------|---------|
| Windows 10 VM | Target endpoint (VirtualBox / VMware) |
| Sysmon v15 | Deep endpoint telemetry |
| Splunk Free 9.x | Log aggregation and SIEM |
| Python 3 | Attack simulation scripts |
| Sigma Rules | Portable detection rule format |
| MITRE ATT&CK | Threat behavior framework |

---

## Detection Coverage

| Technique | MITRE ID | Splunk Query | Status |
|-----------|----------|--------------|--------|
| Brute Force Login | T1110.001 | `detection_rules.spl` | ✅ Detected |
| PowerShell Encoded Command | T1059.001 | `detection_rules.spl` | ✅ Detected |
| Suspicious Process Spawn | T1059 | `detection_rules.spl` | ✅ Detected |
| Credential Dumping Attempt | T1003 | `detection_rules.spl` | ✅ Detected |
| Lateral Movement via PsExec | T1570 | `detection_rules.spl` | ✅ Detected |

---

## Setup Guide

See [`docs/lab_setup.md`](docs/lab_setup.md) for full environment setup instructions.

### Quick Start

1. Install VirtualBox and create a Windows 10 VM
2. Install Sysmon with the provided config:
   ```
   sysmon64.exe -accepteula -i sysmon_config/sysmonconfig.xml
   ```
3. Install Splunk Free and add the Windows Event Log input
4. Import `splunk_queries/detection_rules.spl` as saved searches
5. Run simulations from `scripts/` on the Windows VM
6. Review alerts in Splunk and triage using `reports/triage_template.md`

---

## Project Structure

```
threat-detection-lab/
├── sysmon_config/
│   └── sysmonconfig.xml          # Sysmon telemetry configuration
├── splunk_queries/
│   └── detection_rules.spl       # SPL detection queries
├── scripts/
│   ├── simulate_brute_force.py   # Simulates failed login attempts
│   ├── simulate_powershell.py    # Simulates PS encoded commands
│   └── simulate_process_abuse.py # Simulates suspicious child processes
├── mitre_mapping/
│   └── attack_mapping.json       # MITRE ATT&CK technique mappings
├── reports/
│   ├── triage_template.md        # Incident triage template
│   └── sample_findings.md        # Sample triage output
└── docs/
    └── lab_setup.md              # Full environment setup guide
```

---

## Sample Alert: PowerShell Encoded Command

**Trigger:** Sysmon Event ID 1 — Process Create  
**Command observed:** `powershell.exe -EncodedCommand <base64>`  
**MITRE Technique:** T1059.001 — Command and Scripting Interpreter: PowerShell  
**Severity:** High  
**Triage Action:** Decode the base64 payload, identify the calling process, check for outbound network connections, escalate if C2 indicators present.

---

## References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Sysmon Documentation](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Splunk Security Essentials](https://splunkbase.splunk.com/app/3435)
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Sigma Rules Repository](https://github.com/SigmaHQ/sigma)
