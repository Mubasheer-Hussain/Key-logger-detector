"""
file_monitor.py
Watches common temp/AppData paths for suspicious keylog-style file creation
and monitors writes to files with suspicious names.
"""

import os
import json
import time
import threading
import datetime

# ── Load threat database ──────────────────────────────────────────────────────
_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "known_threats.json")
with open(_DB_PATH, "r") as f:
    THREAT_DB = json.load(f)

SUSP_EXTENSIONS   = THREAT_DB.get("suspicious_exts", [".log", ".dat", ".tmp", ".kl"])
SUSP_LOG_PATTERNS = THREAT_DB.get("suspicious_log_patterns", ["keylog", "keys_", "captured_"])
THREAT_LEVELS     = THREAT_DB["threat_levels"]

# Common directories targeted by keyloggers
WATCH_DIRS = [
    os.path.expandvars(r"%APPDATA%"),
    os.path.expandvars(r"%LOCALAPPDATA%"),
    os.path.expandvars(r"%TEMP%"),
    os.path.expandvars(r"%USERPROFILE%"),
    "C:\\Windows\\Temp",
]

# ── State ─────────────────────────────────────────────────────────────────────
_baseline    : dict[str, float] = {}   # path → mtime
_findings    : list[dict]       = []
_lock        = threading.Lock()
_running     = False
_thread      : threading.Thread | None = None


def _is_suspicious_file(filepath: str) -> tuple[bool, str]:
    name = os.path.basename(filepath).lower()
    ext  = os.path.splitext(name)[1]

    for pattern in SUSP_LOG_PATTERNS:
        if pattern in name:
            return True, f"File name matches keylog pattern: '{pattern}'"

    if ext in SUSP_EXTENSIONS:
        for pattern in SUSP_LOG_PATTERNS:
            if pattern in name:
                return True, f"Suspicious ext '{ext}' with keylog name pattern"

    return False, ""


def _build_baseline():
    global _baseline
    snapshot = {}
    for watch_dir in WATCH_DIRS:
        if not os.path.isdir(watch_dir):
            continue
        try:
            for root, _, files in os.walk(watch_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        snapshot[fpath] = os.path.getmtime(fpath)
                    except OSError:
                        pass
        except PermissionError:
            pass
    return snapshot


def _monitor_loop(callback):
    """Background loop: poll watched dirs for new or modified suspicious files."""
    global _baseline, _findings, _running

    _baseline = _build_baseline()

    while _running:
        time.sleep(5)  # poll every 5 seconds
        new_snapshot = _build_baseline()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for fpath, mtime in new_snapshot.items():
            is_new      = fpath not in _baseline
            is_modified = not is_new and abs(mtime - _baseline[fpath]) > 0.01
            if is_new or is_modified:
                suspicious, reason = _is_suspicious_file(fpath)
                if suspicious:
                    finding = {
                        "type":         "FILE",
                        "path":         fpath,
                        "change":       "NEW" if is_new else "MODIFIED",
                        "threat_level": THREAT_LEVELS.get("suspicious_file_write", "MEDIUM"),
                        "reasons":      [reason],
                        "timestamp":    now,
                    }
                    with _lock:
                        _findings.append(finding)
                    if callback:
                        callback(finding)

        _baseline = new_snapshot


# ── Public API ────────────────────────────────────────────────────────────────

def start_monitoring(callback=None):
    """Start background file monitoring. callback(finding) called on detection."""
    global _running, _thread
    if _running:
        return
    _running = True
    _thread  = threading.Thread(target=_monitor_loop, args=(callback,), daemon=True)
    _thread.start()


def stop_monitoring():
    global _running
    _running = False


def get_findings() -> list[dict]:
    with _lock:
        return list(_findings)


def clear_findings():
    with _lock:
        _findings.clear()
