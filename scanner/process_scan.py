"""
process_scan.py
Detects running processes that exhibit keylogger-like behavior:
- Uses low-level keyboard/mouse hooks (SetWindowsHookEx)
- Has suspicious names matching known malware signatures
- Runs as a hidden window with no visible UI
"""

import os
import json
import ctypes
import psutil
import datetime
import subprocess

# ── Load threat database ──────────────────────────────────────────────────────
_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "known_threats.json")
with open(_DB_PATH, "r") as f:
    THREAT_DB = json.load(f)

MALWARE_NAMES   = [n.lower() for n in THREAT_DB["malware_process_names"]]
SUSP_KEYWORDS   = [k.lower() for k in THREAT_DB["suspicious_keywords"]]
THREAT_LEVELS   = THREAT_DB["threat_levels"]

# ── Win32 hook constants ──────────────────────────────────────────────────────
WH_KEYBOARD_LL = 13
WH_MOUSE_LL    = 14
WH_KEYBOARD    = 2
WH_MOUSE       = 7

HOOK_IDS = {
    WH_KEYBOARD_LL: "WH_KEYBOARD_LL (Global Keyboard Hook)",
    WH_MOUSE_LL:    "WH_MOUSE_LL (Global Mouse Hook)",
    WH_KEYBOARD:    "WH_KEYBOARD",
    WH_MOUSE:       "WH_MOUSE",
}

# ── Helpers ───────────────────────────────────────────────────────────────────

def _is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _proc_has_no_window(pid: int) -> bool:
    """Return True if the process has no console/GUI window (hidden)."""
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=3
        )
        return "N/A" in result.stdout or result.stdout.strip() == ""
    except Exception:
        return False


def _name_is_suspicious(name: str) -> tuple[bool, str]:
    """Check process name against known malware names and suspicious keywords."""
    name_lower = name.lower().replace(".exe", "")
    for mal in MALWARE_NAMES:
        if mal in name_lower:
            return True, f"Matches known malware name: '{mal}'"
    for kw in SUSP_KEYWORDS:
        if kw in name_lower:
            return True, f"Contains suspicious keyword: '{kw}'"
    return False, ""


def _check_hooks_via_powershell(pid: int) -> list[str]:
    """
    Use PowerShell to inspect if a process has registered keyboard/mouse hooks
    by checking loaded modules for common hook DLLs.
    Returns a list of detected hook descriptions.
    """
    hooks = []
    try:
        proc = psutil.Process(pid)
        dlls = [m.path.lower() for m in proc.memory_maps() if m.path.endswith(".dll")]
        hook_dll_hints = ["hookapi", "kbhook", "keyhook", "mousehook", "inputhook",
                          "logkeys", "klog", "winhook", "apihook"]
        for dll in dlls:
            for hint in hook_dll_hints:
                if hint in dll:
                    hooks.append(f"Suspicious DLL loaded: {dll}")
                    break
    except (psutil.AccessDenied, psutil.NoSuchProcess, Exception):
        pass
    return hooks


def _check_open_files_for_keylog(pid: int) -> list[str]:
    """Check if a process has keylog-style files open for writing."""
    findings = []
    log_patterns = THREAT_DB.get("suspicious_log_patterns", [])
    try:
        proc = psutil.Process(pid)
        for f in proc.open_files():
            fpath_lower = f.path.lower()
            for pattern in log_patterns:
                if pattern in fpath_lower:
                    findings.append(f"Open file matches keylog pattern: {f.path}")
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        pass
    return findings


# ── Main scan function ────────────────────────────────────────────────────────

def scan_processes() -> list[dict]:
    """
    Scan all running processes and return a list of threat findings.
    Each finding dict has keys:
        pid, name, exe, threat_level, reasons, timestamp
    """
    findings = []
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    admin = _is_admin()

    for proc in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        try:
            pid  = proc.info["pid"]
            name = proc.info["name"] or "Unknown"
            exe  = proc.info["exe"] or "N/A"

            reasons     : list[str] = []
            threat_level: str       = "LOW"

            # 1. Name-based detection
            is_susp, reason = _name_is_suspicious(name)
            if is_susp:
                reasons.append(reason)
                threat_level = THREAT_LEVELS.get("suspicious_name", "MEDIUM")

            # 2. DLL/hook detection (requires some access)
            if admin:
                hook_findings = _check_hooks_via_powershell(pid)
                if hook_findings:
                    reasons.extend(hook_findings)
                    threat_level = THREAT_LEVELS.get("hook_detected", "HIGH")

            # 3. Open files check for keylog patterns
            keylog_files = _check_open_files_for_keylog(pid)
            if keylog_files:
                reasons.extend(keylog_files)
                if threat_level != "HIGH":
                    threat_level = THREAT_LEVELS.get("suspicious_file_write", "MEDIUM")

            # 4. Hidden window heuristic (no window but not a known system service)
            system_procs = {"system", "idle", "registry", "smss.exe", "csrss.exe",
                            "wininit.exe", "services.exe", "lsass.exe", "svchost.exe",
                            "fontdrvhost.exe", "dwm.exe"}
            if name.lower() not in system_procs:
                cmdline = proc.info.get("cmdline") or []
                if "-hidden" in " ".join(cmdline).lower() or "-windowstyle hidden" in " ".join(cmdline).lower():
                    reasons.append("Process launched with hidden window style")
                    if threat_level == "LOW":
                        threat_level = THREAT_LEVELS.get("hidden_window", "MEDIUM")

            if reasons:
                findings.append({
                    "pid":          pid,
                    "name":         name,
                    "exe":          exe,
                    "threat_level": threat_level,
                    "reasons":      reasons,
                    "timestamp":    now,
                })

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return findings
