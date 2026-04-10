# Lab Setup Guide — Threat Detection & Incident Triage Lab

Complete setup guide for building the home SOC environment from scratch.

---

## Prerequisites

- Host machine with at least 16GB RAM and 100GB free disk space
- VirtualBox 7.x or VMware Workstation / Fusion
- Windows 10 ISO (Evaluation from Microsoft)
- Splunk Free account (splunk.com)
- Internet connection for downloads

---

## Step 1: Create the Windows VM

1. Download VirtualBox: https://www.virtualbox.org/
2. Download Windows 10 Evaluation ISO: https://www.microsoft.com/en-us/evalcenter/evaluate-windows-10-enterprise
3. Create VM with:
   - **RAM:** 4096 MB minimum
   - **CPU:** 2 cores
   - **Disk:** 60 GB dynamic
   - **Network:** NAT (for internet access) + Host-Only Adapter (for Splunk forwarding)
4. Install Windows 10 on the VM
5. Complete setup and create a local admin account

---

## Step 2: Install Sysmon

1. Download Sysmon from Microsoft Sysinternals:
   ```
   https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon
   ```
2. Copy `sysmonconfig.xml` from this repo to the VM (shared folder or USB)
3. Open an elevated Command Prompt on the VM and run:
   ```cmd
   sysmon64.exe -accepteula -i C:\path\to\sysmonconfig.xml
   ```
4. Verify Sysmon is running:
   ```cmd
   sc query sysmon64
   ```
5. Check Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational
   - You should see events flowing immediately

---

## Step 3: Enable Windows Audit Policies

Enable security logging for brute force detection:

```cmd
:: Run as Administrator
auditpol /set /subcategory:"Logon" /failure:enable /success:enable
auditpol /set /subcategory:"Account Lockout" /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
```

Verify:
```cmd
auditpol /get /category:"Logon/Logoff"
```

---

## Step 4: Install Splunk Free

1. Download Splunk Free: https://www.splunk.com/en_us/download/splunk-enterprise.html
   - You can install on the VM or on your host machine
2. Run the installer and accept defaults
3. Set admin username and password
4. Access Splunk at: http://localhost:8000
5. License: Use the free license (500MB/day ingest limit — sufficient for lab)

---

## Step 5: Configure Splunk Data Inputs

### Add Windows Event Log Input

1. In Splunk: **Settings → Data Inputs → Local Event Log Collection → Add New**
2. Add these logs:
   - `Security` (for Event IDs 4624, 4625, 4771)
   - `Application`
   - `System`
3. Set index to `wineventlog`

### Add Sysmon Log Input

1. **Settings → Data Inputs → Local Event Log Collection → Add New**
2. Log name: `Microsoft-Windows-Sysmon/Operational`
3. Set index to `sysmon`

### Verify Data is Flowing

Run this search in Splunk:
```spl
index=sysmon OR index=wineventlog | stats count by index, source
```
You should see events from both indexes.

---

## Step 6: Import Detection Queries

1. In Splunk: **Search & Reporting → Searches, Reports, and Alerts**
2. For each rule in `splunk_queries/detection_rules.spl`:
   - Click **Save As → Alert**
   - Set alert condition: `Number of results > 0`
   - Set schedule: **Real-time** or every **5 minutes**
   - Set alert action: **Add to Triggered Alerts**

---

## Step 7: Run Simulations

With Sysmon and Splunk collecting events, run the simulation scripts from `scripts/`:

```cmd
:: On the Windows VM, run with Python 3
python scripts\simulate_brute_force.py --attempts 10
python scripts\simulate_powershell.py
python scripts\simulate_process_abuse.py
```

After each simulation:
1. Wait 2-3 minutes for events to appear in Splunk
2. Run the corresponding detection query
3. Confirm the alert fires

---

## Step 8: Triage Practice

Use the sample findings in `reports/sample_findings.md` as a template.

After a simulated attack:
1. Open the triggered alert in Splunk
2. Follow the triage steps in `mitre_mapping/attack_mapping.json`
3. Document findings in a new report following the `sample_findings.md` template
4. Map findings to MITRE ATT&CK

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| No events in Splunk | Check Sysmon service is running: `sc query sysmon64` |
| Events in Sysmon but not Splunk | Verify the data input log path matches exactly |
| Brute force simulation not generating events | Ensure audit policy for Logon events is enabled |
| PowerShell simulation blocked | Check if Windows Defender is blocking the script; whitelist for lab use |

---

## Resources

- [Sysmon Documentation](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Splunk Search Tutorial](https://docs.splunk.com/Documentation/Splunk/latest/SearchTutorial)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Sigma Rules](https://github.com/SigmaHQ/sigma)
- [Splunk Security Essentials App](https://splunkbase.splunk.com/app/3435)
