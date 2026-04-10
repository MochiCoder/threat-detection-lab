"""
simulate_brute_force.py
-----------------------
Threat Detection Lab - Safe Brute Force Simulation

Simulates repeated failed login attempts to trigger Windows Event ID 4625
(An account failed to log on). This is safe — it uses invalid credentials
intentionally and does NOT compromise any accounts.

Purpose:
    Validate that the Splunk detection rule for T1110.001 (Brute Force:
    Password Guessing) fires correctly when multiple failed logins occur
    within a short time window.

MITRE ATT&CK: T1110.001 - Brute Force: Password Guessing
Expected Event: Windows Security Log - EventCode 4625

Usage (run on Windows VM):
    python simulate_brute_force.py --target localhost --attempts 10

Requirements:
    pip install python-nmap (optional, for remote simulation)
    Windows VM with auditing enabled (Group Policy -> Audit Logon Events)
"""

import subprocess
import argparse
import time
import datetime
import sys
import os

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

FAKE_USERNAMES = [
    "administrator",
    "admin",
    "svc_backup",
    "helpdesk",
    "testuser",
    "jsmith",
    "adominguez",
    "svc_sql",
    "operator",
    "guest",
]

FAKE_PASSWORDS = [
    "Password1",
    "Welcome1!",
    "Summer2024!",
    "P@ssw0rd",
    "Admin123",
    "letmein",
    "123456",
    "Qwerty!1",
    "company123",
    "Changeme1",
]


def log(msg: str, level: str = "INFO") -> None:
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [{level}] {msg}")


def simulate_local_failed_logins(attempts: int, delay: float) -> None:
    """
    Attempt to authenticate to the local machine using invalid credentials.
    Each attempt generates Windows Security Event 4625.
    """
    log(f"Starting brute force simulation: {attempts} attempts, {delay}s delay")
    log("Target: localhost (local SAM authentication)")
    log("MITRE Technique: T1110.001 - Brute Force: Password Guessing")
    log("-" * 60)

    success_count = 0
    fail_count = 0

    for i in range(attempts):
        username = FAKE_USERNAMES[i % len(FAKE_USERNAMES)]
        password = FAKE_PASSWORDS[i % len(FAKE_PASSWORDS)]

        log(f"Attempt {i+1}/{attempts}: Trying {username}:{password}")

        try:
            # Use net use to attempt authentication - generates Event 4625 on failure
            # This is safe: it always fails because credentials are intentionally wrong
            result = subprocess.run(
                ["net", "use", "\\\\localhost\\IPC$", f"/user:{username}", password],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode == 0:
                log(f"  → Login succeeded (unexpected) for {username}", "WARN")
                # Clean up the connection
                subprocess.run(
                    ["net", "use", "\\\\localhost\\IPC$", "/delete"],
                    capture_output=True,
                )
                success_count += 1
            else:
                log(f"  → Failed login (expected) - Event 4625 generated", "OK")
                fail_count += 1

        except subprocess.TimeoutExpired:
            log(f"  → Connection timed out for {username}", "WARN")
            fail_count += 1
        except FileNotFoundError:
            log("ERROR: 'net' command not found. Run this script on Windows.", "ERROR")
            sys.exit(1)

        time.sleep(delay)

    log("-" * 60)
    log(f"Simulation complete: {fail_count} failed / {success_count} succeeded")
    log(f"Expected Splunk alert: RULE 1 - Brute Force Login Attempt Detection")
    log(f"Expected Event IDs: 4625 (failed logon), 4624 (if any succeed)")
    log(f"Check Splunk: index=wineventlog EventCode=4625 | stats count by host")


def print_detection_note() -> None:
    """Print a note about what to look for in Splunk after running."""
    print()
    print("=" * 60)
    print("DETECTION VALIDATION STEPS")
    print("=" * 60)
    print("1. Open Splunk at http://localhost:8000")
    print("2. Run: index=wineventlog EventCode=4625")
    print("3. Confirm events generated in last 5 minutes")
    print("4. Run the RULE 1 query from detection_rules.spl")
    print("5. Confirm alert threshold (>=5 failures) was met")
    print()
    print("MITRE ATT&CK Mapping:")
    print("  Tactic:    Credential Access")
    print("  Technique: T1110 - Brute Force")
    print("  Sub-tech:  T1110.001 - Password Guessing")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="Safe brute force login simulation for SOC lab detection testing."
    )
    parser.add_argument(
        "--attempts",
        type=int,
        default=10,
        help="Number of login attempts to simulate (default: 10)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        help="Delay in seconds between attempts (default: 0.5)",
    )
    args = parser.parse_args()

    if sys.platform != "win32":
        log(
            "This script is designed for Windows. On Linux/Mac it will not generate "
            "Windows Event IDs. Run on your Windows VM.",
            "WARN",
        )
        log("Showing simulation output only (no actual events generated).")

    log("=" * 60)
    log("THREAT DETECTION LAB - Brute Force Simulation")
    log("Safe simulation: uses intentionally invalid credentials")
    log("Purpose: validate SIEM detection for T1110.001")
    log("=" * 60)

    simulate_local_failed_logins(attempts=args.attempts, delay=args.delay)
    print_detection_note()


if __name__ == "__main__":
    main()
