"""
simulate_powershell.py
----------------------
Threat Detection Lab - Safe PowerShell Abuse Simulation

Simulates PowerShell being launched with encoded commands and suspicious flags.
This generates Sysmon Event ID 1 (Process Create) with the command-line arguments
that the detection rules target.

IMPORTANT: The encoded commands used here are BENIGN (they just print harmless
output). The goal is purely to validate that Sysmon captures the event and
Splunk detects the suspicious flags, NOT to execute harmful code.

MITRE ATT&CK: T1059.001 - Command and Scripting Interpreter: PowerShell
Expected Event: Sysmon Event ID 1 (Process Create)

Usage (run on Windows VM):
    python simulate_powershell.py
"""

import subprocess
import base64
import datetime
import sys
import time


def log(msg: str, level: str = "INFO") -> None:
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [{level}] {msg}")


def encode_ps_command(command: str) -> str:
    """Encode a PowerShell command to base64 (UTF-16LE as PS expects)."""
    encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    return encoded


# ──────────────────────────────────────────────────────────────────────────────
# Benign PowerShell payloads used for simulation
# These do nothing harmful — they only trigger the detection signatures
# ──────────────────────────────────────────────────────────────────────────────

SIMULATIONS = [
    {
        "name": "Encoded Command Flag",
        "technique": "T1059.001",
        "description": "PowerShell with -EncodedCommand flag (classic obfuscation indicator)",
        "command_template": [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle", "Hidden",
            "-EncodedCommand",
            "{ENCODED}",
        ],
        "payload": "Write-Output 'Detection lab simulation: encoded command test'",
    },
    {
        "name": "Execution Policy Bypass",
        "technique": "T1059.001",
        "description": "PowerShell with -ExecutionPolicy Bypass (common in malware droppers)",
        "command_template": [
            "powershell.exe",
            "-ExecutionPolicy", "Bypass",
            "-NoProfile",
            "-Command",
            "Write-Output 'Detection lab: execution policy bypass test'",
        ],
        "payload": None,
    },
    {
        "name": "No Profile + Hidden Window",
        "technique": "T1059.001",
        "description": "PowerShell with -NoProfile -WindowStyle Hidden (stealth flags)",
        "command_template": [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle", "Hidden",
            "-Command",
            "Write-Output 'Detection lab: hidden window test'; Start-Sleep 1",
        ],
        "payload": None,
    },
    {
        "name": "Invoke-Expression Pattern",
        "technique": "T1059.001",
        "description": "IEX (Invoke-Expression) — common in fileless malware",
        "command_template": [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            "IEX('Write-Output Detection-Lab-IEX-Test')",
        ],
        "payload": None,
    },
]


def run_simulation(sim: dict, index: int, total: int) -> bool:
    """Run a single PowerShell simulation. Returns True on success."""
    log(f"[{index}/{total}] Simulation: {sim['name']}")
    log(f"  Technique: {sim['technique']}")
    log(f"  Description: {sim['description']}")

    cmd = sim["command_template"].copy()

    # Replace {ENCODED} placeholder with actual base64 if needed
    if sim.get("payload"):
        encoded = encode_ps_command(sim["payload"])
        cmd = [c.replace("{ENCODED}", encoded) for c in cmd]

    log(f"  Command: {' '.join(cmd[:6])}...")  # Truncate for readability

    if sys.platform != "win32":
        log("  → Skipping execution (Windows only). Command would be:", "WARN")
        log(f"    {' '.join(cmd)}", "WARN")
        log("  → In lab: Sysmon Event ID 1 would be generated", "INFO")
        return True

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            log(f"  → Process executed. Sysmon Event ID 1 should be in Splunk.", "OK")
            return True
        else:
            log(f"  → Process exited with code {result.returncode}", "WARN")
            return False

    except subprocess.TimeoutExpired:
        log(f"  → Timeout (10s) — this is acceptable for simulation.", "WARN")
        return True
    except FileNotFoundError:
        log("  → powershell.exe not found. Ensure you are on Windows.", "ERROR")
        return False


def print_detection_note():
    print()
    print("=" * 60)
    print("DETECTION VALIDATION STEPS")
    print("=" * 60)
    print("1. Open Splunk at http://localhost:8000")
    print("2. Run: index=sysmon EventCode=1 Image=*powershell.exe")
    print("3. Look for CommandLine containing -EncodedCommand, -ep bypass, etc.")
    print("4. Run the RULE 2 query from detection_rules.spl")
    print("5. Confirm alert fired for each simulation run")
    print()
    print("MITRE ATT&CK Mapping:")
    print("  Tactic:    Execution")
    print("  Technique: T1059 - Command and Scripting Interpreter")
    print("  Sub-tech:  T1059.001 - PowerShell")
    print("=" * 60)


def main():
    log("=" * 60)
    log("THREAT DETECTION LAB - PowerShell Abuse Simulation")
    log("All payloads are BENIGN — for detection testing only")
    log("Purpose: validate SIEM detection for T1059.001")
    log("=" * 60)

    results = []
    total = len(SIMULATIONS)

    for i, sim in enumerate(SIMULATIONS, start=1):
        success = run_simulation(sim, i, total)
        results.append((sim["name"], "PASS" if success else "FAIL"))
        time.sleep(1)  # Brief pause between simulations

    log("-" * 60)
    log("Simulation Results:")
    for name, status in results:
        log(f"  {status}: {name}")

    log(f"Expected Splunk alert: RULE 2 - PowerShell Encoded Command Execution")
    print_detection_note()


if __name__ == "__main__":
    main()
