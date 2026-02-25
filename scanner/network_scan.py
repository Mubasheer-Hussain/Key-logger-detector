"""
network_scan.py
Detects processes making suspicious outbound network connections —
a common sign of keyloggers exfiltrating captured data.
"""

import os
import json
import socket
import psutil
import datetime

# ── Load threat database ──────────────────────────────────────────────────────
_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "known_threats.json")
with open(_DB_PATH, "r") as f:
    THREAT_DB = json.load(f)

HIGH_RISK_PORTS = set(THREAT_DB.get("high_risk_ports", []))
THREAT_LEVELS   = THREAT_DB["threat_levels"]
SUSP_KEYWORDS   = [k.lower() for k in THREAT_DB.get("suspicious_keywords", [])]
MALWARE_NAMES   = [n.lower() for n in THREAT_DB.get("malware_process_names", [])]

# Well-known safe processes that commonly open network connections
WHITELISTED_PROCS = {
    "svchost.exe", "lsass.exe", "services.exe", "system",
    "msedge.exe", "chrome.exe", "firefox.exe", "explorer.exe",
    "onedrive.exe", "teams.exe", "slack.exe", "discord.exe",
    "code.exe", "pycharm64.exe", "python.exe", "pythonw.exe",
    "node.exe", "wininit.exe", "spoolsv.exe"
}


def _is_private_ip(ip: str) -> bool:
    """Check if IP is a local/private address (not exfiltration target)."""
    try:
        packed = socket.inet_aton(ip)
    except socket.error:
        return False
    # 10.x, 172.16-31.x, 192.168.x — RFC 1918
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or any(ip.startswith(f"172.{i}.") for i in range(16, 32))
        or ip == "127.0.0.1"
        or ip.startswith("::1")
    )


def scan_network_connections() -> list[dict]:
    """
    Inspect all active TCP/UDP connections and flag suspicious ones.
    Returns a list of finding dicts.
    """
    findings = []
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Build PID → process info map
    pid_map: dict[int, psutil.Process] = {}
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pid_map[proc.info["pid"]] = proc
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    try:
        connections = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return findings  # Need elevated perms for full connection list

    for conn in connections:
        if conn.status != "ESTABLISHED":
            continue
        if not conn.raddr:
            continue

        remote_ip   = conn.raddr.ip
        remote_port = conn.raddr.port
        pid         = conn.pid

        # Skip private/loopback addresses
        if _is_private_ip(remote_ip):
            continue

        # Get process info
        proc = pid_map.get(pid)
        if proc is None:
            continue

        try:
            pname = (proc.info.get("name") or "").lower()
            pexe  = proc.info.get("exe") or "N/A"
        except Exception:
            continue

        # Skip whitelisted processes
        if pname in WHITELISTED_PROCS:
            continue

        reasons      : list[str] = []
        threat_level : str       = "LOW"

        # 1. Known high-risk port
        if remote_port in HIGH_RISK_PORTS:
            reasons.append(f"Outbound connection to high-risk port {remote_port} @ {remote_ip}")
            threat_level = THREAT_LEVELS.get("suspicious_network", "HIGH")

        # 2. Process name matches malware signatures
        for mal in MALWARE_NAMES:
            if mal in pname.replace(".exe", ""):
                reasons.append(f"Process name matches malware signature: '{mal}'")
                threat_level = THREAT_LEVELS.get("suspicious_network", "HIGH")
                break

        # 3. Suspicious keyword in process name
        for kw in SUSP_KEYWORDS:
            if kw in pname.replace(".exe", ""):
                reasons.append(f"Process name contains suspicious keyword: '{kw}'")
                if threat_level == "LOW":
                    threat_level = "MEDIUM"
                break

        # 4. Any unknown process making external connections
        if not reasons:
            reasons.append(f"Unknown process making external connection to {remote_ip}:{remote_port}")
            threat_level = "LOW"

        if threat_level in ("MEDIUM", "HIGH"):
            findings.append({
                "type":         "NETWORK",
                "pid":          pid,
                "process":      pname,
                "exe":          pexe,
                "remote_ip":    remote_ip,
                "remote_port":  remote_port,
                "threat_level": threat_level,
                "reasons":      reasons,
                "timestamp":    now,
            })

    return findings
