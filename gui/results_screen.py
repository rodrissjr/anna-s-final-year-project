"""
results_screen.py — Full Scan Report Screen (Screen 3 of 5).

Shown when the user clicks "Open Report" in the popup, or directly when
main.py is launched with --results <json>.

Sections:
  1. Device & scan metadata header
  2. Threat table — color-coded by severity (CRITICAL/HIGH/MEDIUM/LOW)
  3. System Protection Actions — checklist of automated responses
  4. Footer buttons — Remove USB | Export TXT | Export PDF | Export JSON | Close
"""

import json
import os
import subprocess
import sys
import tkinter as tk
from datetime import datetime
from tkinter import ttk, filedialog, messagebox
from typing import Callable, List, Optional

from modules.scanner  import ScanResult
from modules.heuristic import HeuristicHit
import modules.reporter as reporter

from gui.theme import (
    BG, FG, FG2, PRIMARY, ACCENT, SUCCESS, WARNING, DANGER,
    FONT_H2, FONT_H3, FONT_BODY, FONT_SMALL,
    add_hover_effect,
)

_SEVERITY_BG = {
    "CRITICAL": "#3B0000",
    "HIGH":     "#4A0000",
    "MEDIUM":   "#4A3800",
    "LOW":      "#1E2E35",
}
_SEVERITY_BADGE = {
    "CRITICAL": ("#B71C1C", "CRITICAL"),
    "HIGH":     ("#D32F2F", "HIGH"),
    "MEDIUM":   ("#E65100", "MEDIUM"),
    "LOW":      ("#546E7A", "LOW"),
}


def _fmt_time(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime("%d %b %Y  —  %I:%M %p")
    except Exception:
        return "—"


class ResultsScreen(ttk.Frame):
    """
    Full scan report view with threat table, protection actions, and export.
    """

    def __init__(
        self,
        parent: tk.Widget,
        scan_result: ScanResult,
        heuristic_hits: List[HeuristicHit],
        report_path:       str = "",
        device_vendor:     str = "Unknown",
        device_name:       str = "Unknown",
        device_id:         str = "",
        actions_taken:     Optional[List[str]] = None,
        overall_severity:  str = "NONE",
        mount_point:       str = "",
        device_node:       str = "",
        on_quarantine_click: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent, style="TFrame")

        # Guard: if scan_result is None (e.g. nav button clicked before any scan),
        # substitute an empty ScanResult so the screen renders without crashing.
        if scan_result is None:
            from modules.scanner import ScanResult
            scan_result = ScanResult(mount_point="", device_node="")

        self._sr            = scan_result
        self._hits          = heuristic_hits
        self._report_path   = report_path
        self._device_vendor = device_vendor
        self._device_name   = device_name
        self._device_id     = device_id
        self._actions       = actions_taken or []
        self._severity      = overall_severity
        self._mount_point   = mount_point or getattr(scan_result, "mount_point", "")
        self._device_node   = device_node or getattr(scan_result, "device_node", "")
        self._on_quarantine = on_quarantine_click

        self._total = len(self._sr.threats) + len(self._hits)
        self._build_ui()

    # ── UI Construction ───────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self._build_header()
        self._build_device_info()
        self._build_threat_table()
        self._build_protection_actions()
        self._build_footer()

    # ── 1. Status header ──────────────────────────────────────────────────────

    def _build_header(self) -> None:
        if self._total == 0:
            bg, icon, text = SUCCESS, "✅", "USB Security Report — CLEAN"
        elif self._severity == "CRITICAL":
            bg, icon, text = "#B71C1C", "🚨", "USB Security Report — CRITICAL THREAT"
        elif self._severity == "HIGH":
            bg, icon, text = DANGER, "⚠", "USB Security Report — THREAT DETECTED"
        else:
            bg, icon, text = WARNING, "⚠", "USB Security Report — SUSPICIOUS"

        hdr = tk.Frame(self, bg=bg, pady=12)
        hdr.pack(fill="x")
        tk.Label(hdr, text=f"  {icon}  {text}",
                 bg=bg, fg=FG, font=FONT_H2, anchor="w").pack(side="left", padx=16)

        # Summary badges
        badge_frame = tk.Frame(hdr, bg=bg)
        badge_frame.pack(side="right", padx=16)

        def badge(text: str, color: str) -> None:
            b = tk.Frame(badge_frame, bg=color, padx=8, pady=4)
            b.pack(side="left", padx=3)
            tk.Label(b, text=text, bg=color, fg=FG, font=FONT_SMALL).pack()

        clean_count = max(0, self._sr.files_scanned - self._total)
        badge(f"✓ Clean: {clean_count}", SUCCESS)
        badge(f"⚠ Suspicious: {len(self._hits)}", "#7B5800")
        badge(f"✗ Infected: {len(self._sr.threats)}", "#7B0000")

    # ── 2. Device & scan metadata ─────────────────────────────────────────────

    def _build_device_info(self) -> None:
        info_frame = tk.Frame(self, bg=PRIMARY, padx=20, pady=10)
        info_frame.pack(fill="x")

        device_display = (
            f"{self._device_vendor} {self._device_name}".strip()
            if self._device_vendor not in ("", "Unknown")
            else self._device_name or "USB Drive"
        )

        duration = getattr(self._sr, "duration", 0.0)
        scan_ts  = _fmt_time(getattr(self._sr, "start_time", 0))

        meta = [
            ("Device Name",   device_display),
            ("Device ID",     self._device_id or "—"),
            ("Mount Point",   self._mount_point or getattr(self._sr, "mount_point", "—")),
            ("Scan Time",     scan_ts),
            ("Duration",      f"{duration:.1f} s"),
            ("Files Scanned", str(self._sr.files_scanned)),
            ("Status",        "CLEAN" if self._total == 0 else f"THREAT DETECTED [{self._severity}]"),
        ]

        cols = tk.Frame(info_frame, bg=PRIMARY)
        cols.pack(fill="x")

        # Two columns of metadata
        half = len(meta) // 2 + len(meta) % 2
        for col_idx, chunk in enumerate([meta[:half], meta[half:]]):
            col = tk.Frame(cols, bg=PRIMARY)
            col.pack(side="left", padx=(0, 40), anchor="n")
            for label, value in chunk:
                row = tk.Frame(col, bg=PRIMARY)
                row.pack(fill="x", pady=1)
                status_color = (
                    SUCCESS if label == "Status" and self._total == 0
                    else DANGER  if label == "Status"
                    else FG
                )
                tk.Label(row, text=f"{label}:", bg=PRIMARY, fg=FG2,
                         font=FONT_SMALL, width=14, anchor="w").pack(side="left")
                tk.Label(row, text=value, bg=PRIMARY, fg=status_color,
                         font=FONT_SMALL, anchor="w").pack(side="left")

    # ── 3. Threat table ───────────────────────────────────────────────────────

    def _build_threat_table(self) -> None:
        label_text = (
            "No threats or suspicious files detected." if self._total == 0
            else f"Threats & Suspicious Files  ({self._total} finding(s))"
        )
        tk.Label(self, text=f"  {label_text}", bg=BG, fg=FG2,
                 font=FONT_BODY, anchor="w").pack(fill="x", padx=20, pady=(10, 2))

        tree_frame = tk.Frame(self, bg=BG)
        tree_frame.pack(fill="both", expand=True, padx=20, pady=(0, 6))

        cols = ("sev", "filename", "path", "threat", "action")
        self._tree = ttk.Treeview(tree_frame, columns=cols,
                                  show="headings", style="Treeview")
        self._tree.heading("sev",      text="Severity")
        self._tree.heading("filename", text="File Name")
        self._tree.heading("path",     text="Full Path")
        self._tree.heading("threat",   text="Threat / Reason")
        self._tree.heading("action",   text="Action")

        self._tree.column("sev",      width=80,  minwidth=70,  anchor="center")
        self._tree.column("filename", width=160, minwidth=100)
        self._tree.column("path",     width=240, minwidth=130)
        self._tree.column("threat",   width=220, minwidth=120)
        self._tree.column("action",   width=110, minwidth=80)

        sb = ttk.Scrollbar(tree_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=sb.set)
        self._tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        # Tag colors per severity
        for sev, bg_color in _SEVERITY_BG.items():
            self._tree.tag_configure(sev, background=bg_color, foreground=FG)

        # Populate ClamAV threats (CRITICAL by default)
        for threat in self._sr.threats:
            sev = getattr(threat, "severity", "CRITICAL")
            self._tree.insert("", "end", values=(
                sev,
                os.path.basename(threat.path),
                threat.path,
                threat.threat_name,
                threat.action,
            ), tags=(sev,))

        # Populate heuristic hits
        for hit in self._hits:
            sev = getattr(hit, "severity", "MEDIUM")
            self._tree.insert("", "end", values=(
                sev,
                os.path.basename(hit.path),
                hit.path,
                hit.reason,
                hit.action,
            ), tags=(sev,))

    # ── 4. System Protection Actions ──────────────────────────────────────────

    def _build_protection_actions(self) -> None:
        # Always show this section; it shows what was (or wasn't) done
        section = tk.Frame(self, bg=PRIMARY, padx=20, pady=8)
        section.pack(fill="x")

        tk.Label(section, text="System Protection Actions",
                 bg=PRIMARY, fg=FG, font=FONT_H3, anchor="w").pack(fill="x")

        tk.Frame(section, bg="#546E7A", height=1).pack(fill="x", pady=(4, 6))

        if self._actions:
            for act in self._actions:
                row = tk.Frame(section, bg=PRIMARY)
                row.pack(fill="x", pady=1)
                tk.Label(row, text="  ✔", bg=PRIMARY, fg=SUCCESS,
                         font=FONT_BODY).pack(side="left")
                tk.Label(row, text=f"  {act}", bg=PRIMARY, fg=FG,
                         font=FONT_BODY, anchor="w").pack(side="left")
        else:
            tk.Label(section,
                     text="  ✔  Scan completed — no automated actions required",
                     bg=PRIMARY, fg=SUCCESS, font=FONT_BODY, anchor="w").pack(fill="x")

    # ── 5. Footer buttons ─────────────────────────────────────────────────────

    def _build_footer(self) -> None:
        tk.Frame(self, bg="#2A2A2A", height=1).pack(fill="x")
        footer = tk.Frame(self, bg=BG, pady=10)
        footer.pack(fill="x", padx=20)

        def btn(text: str, bg: str, fg: str, cmd, hover: str) -> tk.Button:
            b = tk.Button(footer, text=text, bg=bg, fg=fg,
                          font=FONT_H3, relief="flat",
                          padx=12, pady=7, cursor="hand2", command=cmd)
            b.pack(side="left", padx=(0, 8))
            add_hover_effect(b, hover, bg)
            return b

        btn("💾  Export TXT", ACCENT, "#000", self._export_txt, "#00B8D4")
        btn("📄  Export PDF", "#5D4037", FG,  self._export_pdf, "#795548")
        btn("{}  Export JSON", "#37474F", FG, self._export_json, "#455A64")

        if self._on_quarantine:
            btn("🔒  Quarantine", PRIMARY, FG, self._on_quarantine, "#283593")

        btn("⏏  Remove USB", "#4A148C", FG, self._remove_usb, "#6A1B9A")

        # Report path label
        if self._report_path:
            tk.Label(
                self,
                text=f"Auto-saved: {self._report_path}",
                bg=BG, fg=FG2, font=FONT_SMALL,
            ).pack(pady=(0, 4))

    # ── Export handlers ───────────────────────────────────────────────────────

    def _export_txt(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export TXT Report",
            defaultextension=".txt",
            filetypes=[("Text file", "*.txt")],
            initialfile="usb_scan_report.txt",
        )
        if not path:
            return
        try:
            import shutil
            if self._report_path and os.path.exists(self._report_path):
                shutil.copy(self._report_path, path)
            else:
                saved = reporter.save_txt_report(
                    self._sr, self._hits,
                    self._device_vendor, self._device_name,
                )
                shutil.copy(saved, path)
            messagebox.showinfo("Exported", f"TXT report saved:\n{path}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))

    def _export_pdf(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export PDF Report",
            defaultextension=".pdf",
            filetypes=[("PDF document", "*.pdf")],
            initialfile="usb_scan_report.pdf",
        )
        if not path:
            return
        ok = reporter.save_pdf_report(
            self._sr, self._hits, path,
            self._device_vendor, self._device_name,
        )
        if ok:
            messagebox.showinfo("Exported", f"PDF report saved:\n{path}")
        else:
            messagebox.showerror(
                "Export Failed",
                "PDF generation failed.\nEnsure ReportLab is installed:\n"
                "  pip install reportlab",
            )

    def _export_json(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export JSON Forensic Report",
            defaultextension=".json",
            filetypes=[("JSON file", "*.json")],
            initialfile="usb_scan_forensic.json",
        )
        if not path:
            return
        ok = reporter.save_json_report(
            scan_result=self._sr,
            heuristic_hits=self._hits,
            device_vendor=self._device_vendor,
            device_name=self._device_name,
            device_id=self._device_id,
            actions_taken=self._actions,
            overall_severity=self._severity,
            dest_path=path,
        )
        if ok:
            messagebox.showinfo("Exported", f"JSON forensic report saved:\n{path}")
        else:
            messagebox.showerror("Export Failed", "Could not write JSON file.")

    def _remove_usb(self) -> None:
        """Attempt to safely unmount the USB drive."""
        mp = self._mount_point
        dn = self._device_node

        # If the drive was already unmounted (threat case), tell the user
        if mp and not os.path.ismount(mp):
            messagebox.showinfo(
                "USB Already Removed",
                "The USB drive has already been unmounted.\n"
                "It is safe to physically remove the device.",
            )
            return

        if not mp and not dn:
            messagebox.showwarning(
                "Cannot Remove",
                "Mount point is not known. Please eject the USB "
                "manually through your file manager.",
            )
            return

        # Try udisksctl (works for user-mounted drives without root)
        if dn:
            result = subprocess.run(
                ["udisksctl", "unmount", "-b", dn],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                messagebox.showinfo(
                    "USB Removed",
                    "USB drive safely unmounted.\n"
                    "You may now physically remove the device.",
                )
                return

        # Fallback: umount
        if mp:
            result = subprocess.run(
                ["umount", mp],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                messagebox.showinfo("USB Removed",
                    "USB drive safely unmounted.\n"
                    "You may now physically remove the device.")
                return

        messagebox.showerror(
            "Unmount Failed",
            "Could not unmount the USB drive automatically.\n"
            "Please use your file manager to safely eject the device.",
        )
