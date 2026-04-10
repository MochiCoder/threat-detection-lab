"""
simulate_process_abuse.py
-------------------------
Threat Detection Lab - Suspicious Process Execution Simulation

Simulates suspicious parent-child process relationships and LOLBin abuse
that are commonly seen in malware post-exploitation phases.

Simulated behaviors:
  1. cmd.exe spawning with suspicious arguments
  2. certutil.exe with decode flag (LOLBin abuse)
  3. net.exe for host enumeration (discovery phase)
  4. whoami/systeminfo for system reconnaissance

All commands are READ-ONLY / non-destructive. Nothing is downloaded,
modified, or exfiltrated. The purpose is purely to generate Sysmon events.

MITRE ATT&CK:
  T1059   - Command and Scripting Interpreter
  T1105   - Ingress Tool Transfer (certutil LOLBin)
  T1087   - Account Discovery
  T1082   - System Information Discovery

Usage (run on Windows VM):
    python simulate_process_abuse.py
"""

import subprocess
import datetime
import sys
import time
from typing import List, Optional


def log(msg: str, level: str = "INFO") -> None:
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [{level}] {msg}")


# ──────────────────────────────────────────────────────────────────────────────
# Simulation definitions
# Each entry describes: the command, what technique it maps to, and what
# Sysmon event it should generate.
# ──────────────────────────────────────────────────────────────────────────────

SIMULATIONS = [
    {
        "name": "System Information Discovery",
        "technique": "T1082 - System Information Discovery",
        "description": "systeminfo.exe run to enumerate OS version and installed patches",
        "cmd": ["systeminfo"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Account Discovery - Local Users",
        "technique": "T1087.001 - Account Discovery: Local Account",
        "description": "net user to list local accounts",
        "cmd": ["net", "user"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Account Discovery - Local Groups",
        "technique": "T1069.001 - Permission Groups Discovery: Local Groups",
        "description": "net localgroup to list local security groups",
        "cmd": ["net", "localgroup"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Account Discovery - Administrators",
        "technique": "T1087.001 - Account Discovery: Local Account",
        "description": "net localgroup administrators to identify privileged accounts",
        "cmd": ["net", "localgroup", "administrators"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Network Share Enumeration",
        "technique": "T1135 - Network Share Discovery",
        "description": "net share to list available network shares",
        "cmd": ["net", "share"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Active TCP Connection Discovery",
        "technique": "T1049 - System Network Connections Discovery",
        "description": "netstat to list active connections and listening ports",
        "cmd": ["netstat", "-ano"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Current User Enumeration",
        "technique": "T1033 - System Owner/User Discovery",
        "description": "whoami to identify the current user context",
        "cmd": ["whoami", "/all"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "LOLBin - Certutil Decode Flag",
        "technique": "T1105 - Ingress Tool Transfer (LOLBin)",
        "description": "certutil.exe with -decode flag (common dropper technique pattern)",
        "cmd": ["certutil", "-decode", "/?"],  # /? shows help, no actual decode
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Running Process Enumeration",
        "technique": "T1057 - Process Discovery",
        "description": "tasklist to enumerate running processes",
        "cmd": ["tasklist", "/v"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
    {
        "name": "Scheduled Task Discovery",
        "technique": "T1053.005 - Scheduled Task/Job Discovery",
        "description": "schtasks to list scheduled tasks (commonly checked for persistence)",
        "cmd": ["schtasks", "/query", "/fo", "LIST"],
        "expected_event": "Sysmon Event ID 1 (Process Create)",
    },
]


def run_command(cmd: List[str], timeout: int = 10) -> Optional[str]:
    """Run a command and return stdout or None on error."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except subprocess.TimeoutExpired:
        return None
    except FileNotFoundError:
        return None


def run_simulation(sim: dict, index: int, total: int) -> bool:
    """Run a single simulation. Returns True on success."""
    log(f"[{index}/{total}] {sim['name']}")
    log(f"  Technique:  {sim['technique']}")
    log(f"  Action:     {sim['description']}")
    log(f"  Command:    {' '.join(sim['cmd'])}")

    if sys.platform != "win32":
        log(
            "  → Simulation only (Windows VM required for Sysmon events). "
            "Showing what would execute.",
            "WARN",
        )
        log(f"  → Expected: {sim['expected_event']}", "INFO")
        return True

    output = run_command(sim["cmd"])

    if output is not None:
        # Show first 3 lines of output as evidence of execution
        lines = output.splitlines()[:3]
        for line in lines:
            log(f"  Output: {line}")
        log(f"  → {sim['expected_event']} generated in Sysmon", "OK")
        return True
    else:
        log(f"  → Command failed or not found", "WARN")
        return False


def print_detection_summary(results: list) -> None:
    print()
    print("=" * 65)
    print("SIMULATION SUMMARY")
    print("=" * 65)
    passed = sum(1 for _, s in results if s == "PASS")
    failed = sum(1 for _, s in results if s == "FAIL")
    print(f"  Passed: {passed}/{len(results)}")
    print(f"  Failed: {failed}/{len(results)}")
    print()
    print("DETECTION VALIDATION STEPS")
    print("-" * 65)
    print("1. Open Splunk at http://localhost:8000")
    print("2. Run: index=sysmon EventCode=1 earliest=-5m")
    print("3. Filter by Image: *net.exe, *certutil.exe, *whoami.exe, etc.")
    print("4. Run RULE 7 from detection_rules.spl (Net enumeration)")
    print("5. Run RULE 8 from detection_rules.spl (Certutil LOLBin)")
    print()
    print("MITRE ATT&CK Coverage:")
    techniques = set(s["technique"].split(" - ")[0] for s in SIMULATIONS)
    for t in sorted(techniques):
        print(f"  {t}")
    print("=" * 65)


def main():
    log("=" * 65)
    log("THREAT DETECTION LAB - Suspicious Process Abuse Simulation")
    log("All commands are read-only / non-destructive")
    log("Purpose: generate Sysmon events for SIEM detection testing")
    log("=" * 65)

    results = []
    total = len(SIMULATIONS)

    for i, sim in enumerate(SIMULATIONS, start=1):
        success = run_simulation(sim, i, total)
        results.append((sim["name"], "PASS" if success else "FAIL"))
        time.sleep(0.5)

    print_detection_summary(results)


if __name__ == "__main__":
    main()
