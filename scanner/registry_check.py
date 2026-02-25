"""
registry_check.py
Scans Windows registry startup locations for suspicious entries
that could indicate keylogger persistence mechanisms.
"""

import os
import json
import winreg
import datetime

# ── Load threat database ──────────────────────────────────────────────────────
_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "known_threats.json")
with open(_DB_PATH, "r") as f:
    THREAT_DB = json.load(f)

SUSP_KEYWORDS      = [k.lower() for k in THREAT_DB.get("suspicious_keywords", [])]
MALWARE_NAMES      = [n.lower() for n in THREAT_DB.get("malware_process_names", [])]
KNOWN_MAL_STARTUP  = [n.lower() for n in THREAT_DB.get("known_malicious_startup_keys", [])]
THREAT_LEVELS      = THREAT_DB["threat_levels"]

# Registry locations commonly abused for persistence
STARTUP_KEYS = [
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows NT\CurrentVersion\Windows"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),
]

HIVE_NAMES = {
    winreg.HKEY_CURRENT_USER:  "HKCU",
    winreg.HKEY_LOCAL_MACHINE: "HKLM",
}


def _read_run_key(hive, subkey: str) -> list[tuple[str, str]]:
    """Read all values from a registry run key. Returns list of (name, value)."""
    entries = []
    try:
        key = winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, data, _ = winreg.EnumValue(key, i)
                entries.append((name, str(data)))
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except (FileNotFoundError, PermissionError, OSError):
        pass
    return entries


def _is_suspicious_entry(name: str, value: str) -> tuple[bool, str, str]:
    """
    Returns (is_suspicious, reason, threat_level).
    """
    name_l  = name.lower()
    value_l = value.lower()

    # 1. Known malicious startup key names
    for mal_key in KNOWN_MAL_STARTUP:
        if mal_key in name_l:
            return True, f"Matches known malicious startup key: '{name}'", THREAT_LEVELS.get("startup_persistence", "HIGH")

    # 2. Known malware process names in value
    for mal in MALWARE_NAMES:
        if mal in value_l:
            return True, f"Startup value references known malware: '{mal}'", THREAT_LEVELS.get("startup_persistence", "HIGH")

    # 3. Suspicious keywords in the entry name
    for kw in SUSP_KEYWORDS:
        if kw in name_l:
            return True, f"Startup key name contains suspicious keyword: '{kw}'", THREAT_LEVELS.get("startup_persistence", "HIGH")

    # 4. Suspicious keywords in the executable path/value
    for kw in SUSP_KEYWORDS:
        if kw in value_l:
            return True, f"Startup value path contains suspicious keyword: '{kw}'", "MEDIUM"

    # 5. Points to suspicious locations (Temp, AppData under odd subfolders)
    suspicious_paths = [
        r"\appdata\local\temp",
        r"\appdata\roaming\temp",
        r"\windows\temp",
        r"\users\public",
    ]
    for sp in suspicious_paths:
        if sp in value_l:
            return True, f"Startup entry executes from suspicious path: {value}", "MEDIUM"

    return False, "", "LOW"


def scan_registry() -> list[dict]:
    """
    Scan registry startup locations for suspicious entries.
    Returns a list of finding dicts.
    """
    findings = []
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for hive, subkey in STARTUP_KEYS:
        entries = _read_run_key(hive, subkey)
        hive_name = HIVE_NAMES.get(hive, "UNKNOWN")
        full_path = f"{hive_name}\\{subkey}"

        for name, value in entries:
            is_susp, reason, threat_level = _is_suspicious_entry(name, value)
            if is_susp:
                findings.append({
                    "type":         "REGISTRY",
                    "key":          full_path,
                    "entry_name":   name,
                    "entry_value":  value,
                    "threat_level": threat_level,
                    "reasons":      [reason],
                    "timestamp":    now,
                })

    return findings
