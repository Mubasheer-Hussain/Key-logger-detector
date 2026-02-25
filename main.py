"""
main.py — Keylogger Detector
A modern Tkinter-based security tool that scans for keylogger-like behavior
across processes, filesystem, network, and registry.

Run with:  python main.py
Note: For deepest detection (hook scanning, full network list), run as Administrator.
"""

import os
import sys
import json
import threading
import datetime
import logging
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

# ── Ensure logs directory exists ──────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOGS_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOGS_DIR, exist_ok=True)

LOG_FILE = os.path.join(LOGS_DIR, "detections.log")
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s  %(levelname)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

# ── Import scanner modules ────────────────────────────────────────────────────
sys.path.insert(0, BASE_DIR)
from scanner import process_scan, file_monitor, network_scan, registry_check

# ── Color palette (dark premium theme) ───────────────────────────────────────
COLORS = {
    "bg":           "#0d1117",
    "panel":        "#161b22",
    "panel_alt":    "#1c2128",
    "border":       "#30363d",
    "accent":       "#58a6ff",
    "accent2":      "#1f6feb",
    "text":         "#e6edf3",
    "text_dim":     "#8b949e",
    "HIGH":         "#f85149",
    "MEDIUM":       "#e3b341",
    "LOW":          "#3fb950",
    "INFO":         "#58a6ff",
    "header_bg":    "#0f1923",
    "btn_bg":       "#21262d",
    "btn_hover":    "#30363d",
    "tag_high":     "#f85149",
    "tag_medium":   "#e3b341",
    "tag_low":      "#3fb950",
    "scrollbar":    "#30363d",
}

FONTS = {
    "title":   ("Segoe UI", 18, "bold"),
    "heading": ("Segoe UI", 11, "bold"),
    "body":    ("Segoe UI", 10),
    "mono":    ("Consolas", 9),
    "small":   ("Segoe UI", 9),
    "badge":   ("Segoe UI", 9, "bold"),
}


# ─────────────────────────────────────────────────────────────────────────────
class KeyloggerDetectorApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("Keylogger Detector  •  Security Scanner")
        self.geometry("1200x760")
        self.minsize(900, 600)
        self.configure(bg=COLORS["bg"])
        self._set_icon()

        self._scan_running  = False
        self._file_mon_on   = False
        self._findings      : list[dict] = []
        self._finding_count = tk.IntVar(value=0)
        self._status_text   = tk.StringVar(value="Ready — press  Start Scan  to begin")
        self._high_count    = tk.IntVar(value=0)
        self._med_count     = tk.IntVar(value=0)
        self._low_count     = tk.IntVar(value=0)

        self._build_ui()
        self._apply_styles()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ── Window icon (graceful if no icon file) ────────────────────────────────
    def _set_icon(self):
        icon_path = os.path.join(BASE_DIR, "data", "icon.ico")
        if os.path.isfile(icon_path):
            try:
                self.iconbitmap(icon_path)
            except Exception:
                pass

    # ── Style configuration ───────────────────────────────────────────────────
    def _apply_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")

        # Treeview
        style.configure("Threat.Treeview",
                         background=COLORS["panel"],
                         foreground=COLORS["text"],
                         fieldbackground=COLORS["panel"],
                         borderwidth=0,
                         rowheight=28,
                         font=FONTS["body"])
        style.configure("Threat.Treeview.Heading",
                         background=COLORS["header_bg"],
                         foreground=COLORS["accent"],
                         font=FONTS["heading"],
                         relief="flat")
        style.map("Threat.Treeview",
                  background=[("selected", COLORS["accent2"])],
                  foreground=[("selected", "#ffffff")])

        # Scrollbar
        style.configure("Dark.Vertical.TScrollbar",
                         background=COLORS["panel"],
                         troughcolor=COLORS["bg"],
                         arrowcolor=COLORS["text_dim"],
                         borderwidth=0)

        # Notebook tabs
        style.configure("Dark.TNotebook",
                         background=COLORS["bg"],
                         borderwidth=0)
        style.configure("Dark.TNotebook.Tab",
                         background=COLORS["panel"],
                         foreground=COLORS["text_dim"],
                         padding=[16, 8],
                         font=FONTS["body"])
        style.map("Dark.TNotebook.Tab",
                  background=[("selected", COLORS["panel_alt"])],
                  foreground=[("selected", COLORS["text"])])

        # Separator
        style.configure("TSeparator", background=COLORS["border"])

    # ── UI layout ─────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        self._build_stats_bar()
        self._build_notebook()
        self._build_status_bar()

    def _build_header(self):
        hdr = tk.Frame(self, bg=COLORS["header_bg"], pady=0)
        hdr.pack(fill="x", side="top")

        # Logo / title
        left = tk.Frame(hdr, bg=COLORS["header_bg"])
        left.pack(side="left", padx=20, pady=12)

        tk.Label(left, text="🛡", font=("Segoe UI Emoji", 22),
                 bg=COLORS["header_bg"], fg=COLORS["accent"]).pack(side="left")
        tk.Label(left, text="  Keylogger Detector", font=FONTS["title"],
                 bg=COLORS["header_bg"], fg=COLORS["text"]).pack(side="left")
        tk.Label(left, text="  v1.0", font=FONTS["small"],
                 bg=COLORS["header_bg"], fg=COLORS["text_dim"]).pack(side="left", pady=(6, 0))

        # Buttons (right side)
        right = tk.Frame(hdr, bg=COLORS["header_bg"])
        right.pack(side="right", padx=20, pady=8)

        self._btn_scan = self._make_button(right, "▶  Start Scan",
                                           self._start_scan, accent=True)
        self._btn_scan.pack(side="left", padx=6)

        self._btn_file_mon = self._make_button(right, "📁  File Monitor: OFF",
                                               self._toggle_file_monitor)
        self._btn_file_mon.pack(side="left", padx=6)

        self._make_button(right, "🗑  Clear", self._clear_results).pack(side="left", padx=6)
        self._make_button(right, "💾  Export Log", self._export_log).pack(side="left", padx=6)

    def _build_stats_bar(self):
        bar = tk.Frame(self, bg=COLORS["panel_alt"], pady=6)
        bar.pack(fill="x", side="top")

        for label, var, color in [
            ("🔴  HIGH",   self._high_count, COLORS["HIGH"]),
            ("🟡  MEDIUM", self._med_count,  COLORS["MEDIUM"]),
            ("🟢  LOW",    self._low_count,  COLORS["LOW"]),
            ("📋  Total",  self._finding_count, COLORS["accent"]),
        ]:
            cell = tk.Frame(bar, bg=COLORS["panel_alt"], padx=24)
            cell.pack(side="left")
            tk.Label(cell, textvariable=var, font=("Segoe UI", 20, "bold"),
                     bg=COLORS["panel_alt"], fg=color).pack()
            tk.Label(cell, text=label, font=FONTS["small"],
                     bg=COLORS["panel_alt"], fg=COLORS["text_dim"]).pack()

        # Divider
        tk.Frame(bar, bg=COLORS["border"], width=1).pack(side="left", fill="y", padx=10)

        # Admin badge
        import ctypes
        try:
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_admin = False

        badge_text  = "✔  Running as Administrator" if is_admin else "⚠  Limited Mode (no admin)"
        badge_color = COLORS["LOW"] if is_admin else COLORS["MEDIUM"]
        tk.Label(bar, text=badge_text, font=FONTS["badge"],
                 bg=COLORS["panel_alt"], fg=badge_color).pack(side="left", padx=16)

    def _build_notebook(self):
        nb = ttk.Notebook(self, style="Dark.TNotebook")
        nb.pack(fill="both", expand=True, padx=12, pady=(8, 0))

        # Tab 1: Threat List
        self._tab_threats = tk.Frame(nb, bg=COLORS["panel"])
        nb.add(self._tab_threats, text="  🚨  Threat List  ")
        self._build_threat_tab(self._tab_threats)

        # Tab 2: Process Details
        self._tab_procs = tk.Frame(nb, bg=COLORS["panel"])
        nb.add(self._tab_procs, text="  ⚙   Processes     ")
        self._build_process_tab(self._tab_procs)

        # Tab 3: Network
        self._tab_net = tk.Frame(nb, bg=COLORS["panel"])
        nb.add(self._tab_net, text="  🌐  Network        ")
        self._build_network_tab(self._tab_net)

        # Tab 4: Registry
        self._tab_reg = tk.Frame(nb, bg=COLORS["panel"])
        nb.add(self._tab_reg, text="  🗝   Registry       ")
        self._build_registry_tab(self._tab_reg)

        # Tab 5: File Activity
        self._tab_files = tk.Frame(nb, bg=COLORS["panel"])
        nb.add(self._tab_files, text="  📂  File Activity  ")
        self._build_file_tab(self._tab_files)

        # Tab 6: Full Log
        self._tab_log = tk.Frame(nb, bg=COLORS["panel"])
        nb.add(self._tab_log, text="  📜  Detection Log  ")
        self._build_log_tab(self._tab_log)

    def _build_status_bar(self):
        bar = tk.Frame(self, bg=COLORS["border"], height=1)
        bar.pack(fill="x")
        status = tk.Frame(self, bg=COLORS["header_bg"], pady=5)
        status.pack(fill="x", side="bottom")
        tk.Label(status, textvariable=self._status_text,
                 font=FONTS["small"], bg=COLORS["header_bg"],
                 fg=COLORS["text_dim"], anchor="w").pack(side="left", padx=16)

    # ── Tab builders ──────────────────────────────────────────────────────────
    def _build_threat_tab(self, parent):
        cols = ("level", "type", "name", "reason", "time")
        headers = ("Severity", "Type", "Process / Item", "Reason", "Time")
        widths  = (90, 90, 180, 480, 130)

        tree, _ = self._make_treeview(parent, cols, headers, widths)
        self._tree_threats = tree

        # Row tags for color coding
        tree.tag_configure("HIGH",   foreground=COLORS["HIGH"])
        tree.tag_configure("MEDIUM", foreground=COLORS["MEDIUM"])
        tree.tag_configure("LOW",    foreground=COLORS["LOW"])
        tree.bind("<<TreeviewSelect>>", self._on_threat_select)

    def _build_process_tab(self, parent):
        cols    = ("pid", "name", "exe", "level", "reasons")
        headers = ("PID", "Process Name", "Executable", "Risk", "Reason(s)")
        widths  = (60, 160, 300, 80, 380)
        tree, _ = self._make_treeview(parent, cols, headers, widths)
        self._tree_procs = tree
        tree.tag_configure("HIGH",   foreground=COLORS["HIGH"])
        tree.tag_configure("MEDIUM", foreground=COLORS["MEDIUM"])
        tree.tag_configure("LOW",    foreground=COLORS["LOW"])

    def _build_network_tab(self, parent):
        cols    = ("pid", "proc", "remote_ip", "port", "level", "reason")
        headers = ("PID", "Process", "Remote IP", "Port", "Risk", "Reason")
        widths  = (60, 150, 160, 60, 80, 440)
        tree, _ = self._make_treeview(parent, cols, headers, widths)
        self._tree_net = tree
        tree.tag_configure("HIGH",   foreground=COLORS["HIGH"])
        tree.tag_configure("MEDIUM", foreground=COLORS["MEDIUM"])

    def _build_registry_tab(self, parent):
        cols    = ("key", "entry", "value", "level", "reason")
        headers = ("Registry Key", "Entry Name", "Value", "Risk", "Reason")
        widths  = (240, 160, 200, 80, 300)
        tree, _ = self._make_treeview(parent, cols, headers, widths)
        self._tree_reg = tree
        tree.tag_configure("HIGH",   foreground=COLORS["HIGH"])
        tree.tag_configure("MEDIUM", foreground=COLORS["MEDIUM"])

    def _build_file_tab(self, parent):
        cols    = ("change", "path", "level", "reason", "time")
        headers = ("Change", "File Path", "Risk", "Reason", "Time")
        widths  = (70, 400, 80, 280, 130)
        tree, _ = self._make_treeview(parent, cols, headers, widths)
        self._tree_files = tree
        tree.tag_configure("MEDIUM", foreground=COLORS["MEDIUM"])
        tree.tag_configure("HIGH",   foreground=COLORS["HIGH"])

    def _build_log_tab(self, parent):
        frame = tk.Frame(parent, bg=COLORS["panel"])
        frame.pack(fill="both", expand=True, padx=8, pady=8)

        self._log_text = scrolledtext.ScrolledText(
            frame,
            font=FONTS["mono"],
            bg=COLORS["bg"],
            fg=COLORS["text"],
            insertbackground=COLORS["accent"],
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self._log_text.pack(fill="both", expand=True)
        self._log_text.tag_configure("HIGH",   foreground=COLORS["HIGH"])
        self._log_text.tag_configure("MEDIUM", foreground=COLORS["MEDIUM"])
        self._log_text.tag_configure("LOW",    foreground=COLORS["LOW"])
        self._log_text.tag_configure("INFO",   foreground=COLORS["INFO"])

    # ── Widget helpers ────────────────────────────────────────────────────────
    def _make_button(self, parent, text, command, accent=False):
        bg = COLORS["accent2"] if accent else COLORS["btn_bg"]
        fg = "#ffffff"
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            font=FONTS["body"],
            bg=bg,
            fg=fg,
            activebackground=COLORS["btn_hover"],
            activeforeground=fg,
            relief="flat",
            padx=14,
            pady=6,
            cursor="hand2",
            bd=0,
        )
        return btn

    def _make_treeview(self, parent, cols, headers, widths):
        frame = tk.Frame(parent, bg=COLORS["panel"])
        frame.pack(fill="both", expand=True, padx=8, pady=8)

        tree = ttk.Treeview(frame, columns=cols, show="headings",
                            style="Threat.Treeview", selectmode="browse")
        for col, hdr, w in zip(cols, headers, widths):
            tree.heading(col, text=hdr)
            tree.column(col, width=w, minwidth=40, stretch=False)

        vsb = ttk.Scrollbar(frame, orient="vertical",
                            command=tree.yview, style="Dark.Vertical.TScrollbar")
        tree.configure(yscrollcommand=vsb.set)

        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return tree, frame

    # ── Scan logic ────────────────────────────────────────────────────────────
    def _start_scan(self):
        if self._scan_running:
            return
        self._scan_running = True
        self._btn_scan.configure(text="⏳  Scanning...", state="disabled")
        self._status_text.set("Scanning processes, registry, and network connections…")
        threading.Thread(target=self._run_scan, daemon=True).start()

    def _run_scan(self):
        all_findings = []
        try:
            # 1. Process scan
            self._update_status("Scanning processes for suspicious hooks and names…")
            proc_findings = process_scan.scan_processes()
            all_findings.extend(proc_findings)

            # 2. Registry scan
            self._update_status("Scanning registry startup keys…")
            reg_findings = registry_check.scan_registry()
            all_findings.extend(reg_findings)

            # 3. Network scan
            self._update_status("Scanning active network connections…")
            net_findings = network_scan.scan_network_connections()
            all_findings.extend(net_findings)

        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Scan Error", str(e)))
        finally:
            self.after(0, lambda: self._update_ui_with_findings(all_findings, proc_findings,
                                                                  reg_findings, net_findings))
            self.after(0, self._finish_scan)

    def _update_status(self, msg: str):
        self.after(0, lambda: self._status_text.set(msg))

    def _finish_scan(self):
        self._scan_running = False
        self._btn_scan.configure(text="▶  Start Scan", state="normal")
        count = self._finding_count.get()
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        if count == 0:
            self._status_text.set(f"✅  Scan complete at {ts} — No threats detected.")
        else:
            self._status_text.set(f"⚠  Scan complete at {ts} — {count} finding(s) detected. Check Threat List.")

    def _update_ui_with_findings(self, all_findings, proc_findings, reg_findings, net_findings):
        self._findings.extend(all_findings)
        highs  = sum(1 for f in all_findings if f.get("threat_level") == "HIGH")
        meds   = sum(1 for f in all_findings if f.get("threat_level") == "MEDIUM")
        lows   = sum(1 for f in all_findings if f.get("threat_level") == "LOW")

        self._high_count.set(self._high_count.get() + highs)
        self._med_count.set(self._med_count.get()   + meds)
        self._low_count.set(self._low_count.get()   + lows)
        self._finding_count.set(self._finding_count.get() + len(all_findings))

        # Populate Threat List (unified)
        for f in all_findings:
            self._add_to_threat_tree(f)

        # Populate Process tab
        for f in proc_findings:
            self._tree_procs.insert("", "end",
                values=(
                    f.get("pid", ""),
                    f.get("name", ""),
                    f.get("exe", ""),
                    f.get("threat_level", ""),
                    "  |  ".join(f.get("reasons", [])),
                ),
                tags=(f.get("threat_level", "LOW"),)
            )

        # Populate Network tab
        for f in net_findings:
            self._tree_net.insert("", "end",
                values=(
                    f.get("pid", ""),
                    f.get("process", ""),
                    f.get("remote_ip", ""),
                    f.get("remote_port", ""),
                    f.get("threat_level", ""),
                    "  |  ".join(f.get("reasons", [])),
                ),
                tags=(f.get("threat_level", "MEDIUM"),)
            )

        # Populate Registry tab
        for f in reg_findings:
            self._tree_reg.insert("", "end",
                values=(
                    f.get("key", ""),
                    f.get("entry_name", ""),
                    f.get("entry_value", "")[:60],
                    f.get("threat_level", ""),
                    "  |  ".join(f.get("reasons", [])),
                ),
                tags=(f.get("threat_level", "HIGH"),)
            )

        # Log to scrolled text + file
        for f in all_findings:
            self._log_finding(f)

    def _add_to_threat_tree(self, f: dict):
        ftype = f.get("type", "PROCESS")
        level = f.get("threat_level", "LOW")
        if ftype == "PROCESS":
            name = f.get("name", "Unknown")
        elif ftype == "NETWORK":
            name = f"{f.get('process', '?')} → {f.get('remote_ip', '?')}:{f.get('remote_port', '?')}"
        elif ftype == "REGISTRY":
            name = f"{f.get('entry_name', '?')} @ {f.get('key', '')[:40]}"
        elif ftype == "FILE":
            name = os.path.basename(f.get("path", "?"))
        else:
            name = str(f)

        reason = "  •  ".join(f.get("reasons", []))
        ts     = f.get("timestamp", "")
        self._tree_threats.insert("", "end",
            values=(level, ftype, name, reason, ts),
            tags=(level,)
        )

    def _log_finding(self, f: dict):
        level  = f.get("threat_level", "LOW")
        ts     = f.get("timestamp", "")
        reason = "; ".join(f.get("reasons", ["unknown"]))
        entry  = f"[{ts}] [{level}] {f.get('type', 'UNKNOWN')} — {reason}\n"

        # Write to file
        logging.warning(entry.strip()) if level == "HIGH" else logging.info(entry.strip())

        # Write to UI log window
        self._log_text.configure(state="normal")
        self._log_text.insert("end", entry, level)
        self._log_text.see("end")
        self._log_text.configure(state="disabled")

    # ── File monitor toggle ────────────────────────────────────────────────────
    def _toggle_file_monitor(self):
        if not self._file_mon_on:
            file_monitor.start_monitoring(callback=self._on_file_finding)
            self._file_mon_on = True
            self._btn_file_mon.configure(text="📁  File Monitor: ON",
                                         bg="#1a6b3a")
            self._status_text.set("📁  File Monitor active — watching AppData, Temp, and user folders…")
        else:
            file_monitor.stop_monitoring()
            self._file_mon_on = False
            self._btn_file_mon.configure(text="📁  File Monitor: OFF",
                                         bg=COLORS["btn_bg"])
            self._status_text.set("File monitor stopped.")

    def _on_file_finding(self, f: dict):
        """Called from background thread when file monitor detects something."""
        self.after(0, lambda: self._handle_file_finding(f))

    def _handle_file_finding(self, f: dict):
        level = f.get("threat_level", "MEDIUM")
        self._findings.append(f)
        self._finding_count.set(self._finding_count.get() + 1)
        if level == "HIGH":
            self._high_count.set(self._high_count.get() + 1)
        else:
            self._med_count.set(self._med_count.get() + 1)

        self._tree_files.insert("", "end",
            values=(
                f.get("change", ""),
                f.get("path", ""),
                level,
                "  |  ".join(f.get("reasons", [])),
                f.get("timestamp", ""),
            ),
            tags=(level,)
        )
        self._add_to_threat_tree(f)
        self._log_finding(f)

    # ── Event handlers ────────────────────────────────────────────────────────
    def _on_threat_select(self, event):
        sel = self._tree_threats.selection()
        if sel:
            item = self._tree_threats.item(sel[0])
            vals = item["values"]
            self._status_text.set(
                f"Selected: [{vals[0]}] {vals[1]} — {vals[2]}  ·  {vals[3]}"
            )

    def _clear_results(self):
        if not messagebox.askyesno("Clear Results", "Clear all findings from the display?\n(Log file will be preserved.)"):
            return
        for tree in (self._tree_threats, self._tree_procs, self._tree_net,
                     self._tree_reg, self._tree_files):
            tree.delete(*tree.get_children())
        self._log_text.configure(state="normal")
        self._log_text.delete("1.0", "end")
        self._log_text.configure(state="disabled")
        self._findings.clear()
        self._finding_count.set(0)
        self._high_count.set(0)
        self._med_count.set(0)
        self._low_count.set(0)
        self._status_text.set("Results cleared. Press  Start Scan  to run again.")

    def _export_log(self):
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("Text", "*.txt"), ("All", "*.*")],
            initialfile=f"keylogger_scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fp:
                json.dump(self._findings, fp, indent=2, default=str)
            self._status_text.set(f"💾  Exported {len(self._findings)} finding(s) to {path}")
        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    def _on_close(self):
        if self._file_mon_on:
            file_monitor.stop_monitoring()
        self.destroy()


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = KeyloggerDetectorApp()
    app.mainloop()
