# Keylogger Detector

A multi-layer keylogger detection tool built in Python with a dark-themed Tkinter GUI. It scans running processes, the filesystem, active network connections, and Windows registry startup entries for behavior commonly associated with keyloggers and spyware.

---

## Features

- **Process scanning** — Detects processes with suspicious names, keylogger-related DLLs loaded in memory, open files matching keylog patterns, or hidden-window launch flags.
- **File system monitoring** — Polls `AppData`, `Temp`, and user profile directories in the background for newly created or modified files matching known keylog naming patterns.
- **Network scanning** — Detects unknown processes making outbound connections on high-risk ports commonly used for data exfiltration (e.g. 4444, 1337, 31337).
- **Registry scanning** — Inspects all `Run` and `RunOnce` startup keys under both `HKCU` and `HKLM` for entries referencing suspicious paths or known malware names.
- **Threat log** — All detections are automatically written to `logs/detections.log` with timestamps and severity levels.
- **JSON export** — Export the full findings of any scan session to a timestamped JSON file.

---

## Requirements

- Python 3.10 or higher
- Windows operating system (uses WinAPI and the Windows registry)

### Python dependencies

```
psutil>=5.9.0
pywin32>=306
```

Install with:

```powershell
pip install -r requirements.txt
```

---

## Project Structure

```
Keylogger detector/
├── main.py                    # Entry point and GUI
├── requirements.txt
├── data/
│   └── known_threats.json     # Malware signatures and threat configuration
├── scanner/
│   ├── __init__.py
│   ├── process_scan.py        # Process and hook detection
│   ├── file_monitor.py        # Background filesystem watcher
│   ├── network_scan.py        # Outbound connection scanner
│   └── registry_check.py     # Registry startup entry scanner
└── logs/
    └── detections.log         # Auto-generated detection log
```

---

## Usage

### Standard run

```powershell
python main.py
```

### Run as Administrator (recommended)

Right-click your terminal or IDE and select **Run as administrator**, then:

```powershell
python main.py
```

Running as Administrator enables:
- Full DLL/memory map inspection for hook detection
- Complete system-wide network connection enumeration

Without elevated privileges the tool still detects threats via name matching, file patterns, and registry inspection.

---

## GUI Overview

| Element | Description |
|---|---|
| Start Scan | Runs process, registry, and network scans |
| File Monitor | Toggles background filesystem polling (every 5 seconds) |
| Clear | Resets the display (log file is preserved) |
| Export Log | Saves all findings to a JSON file |
| Threat List tab | Unified view of all detections across all scan types |
| Processes tab | Detailed per-process findings |
| Network tab | Flagged outbound connections |
| Registry tab | Suspicious startup entries |
| File Activity tab | File system detections from the live monitor |
| Detection Log tab | Full timestamped log with color-coded severity |

Findings are color-coded by severity:

| Level | Meaning |
|---|---|
| HIGH | Strong indicator of malicious activity (hooks, known malware name, persistence) |
| MEDIUM | Suspicious but could be a false positive (keyword match, unknown connection) |
| LOW | Informational — worth noting but unlikely to be malicious on its own |

---

## Known Limitations

- Windows-only. The registry and WinAPI components are not cross-platform.
- Requires Administrator privileges for the deepest level of detection.
- May produce false positives for legitimate software that uses low-level keyboard hooks (e.g. AutoHotkey, accessibility tools, macro software).
- The file monitor uses polling rather than event-driven watching, so there is a delay of up to 5 seconds before a new file is flagged.

---


