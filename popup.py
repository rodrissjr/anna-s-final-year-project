"""
popup.py — Professional USB scan result popup notification.

Spawned by the daemon after every scan (clean or infected).
Shows a compact summary window with two buttons:
  [ Open Report ]  — launches main.py with the full report
  [ Close ]        — dismisses the popup

Usage:
    python3 popup.py <results_json_path>
"""

import json
import os
import subprocess
import sys
import tkinter as tk
from datetime import datetime

# Ensure project root is on sys.path so 'gui' and 'modules' packages import.
# Uses realpath to resolve symlinks; falls back to parent dir if needed.
PROJECT_ROOT = os.path.dirname(os.path.realpath(__file__))
for _p in (PROJECT_ROOT, os.path.dirname(PROJECT_ROOT)):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)

from gui.theme import (
    apply_theme, BG, FG, FG2, PRIMARY, ACCENT,
    SUCCESS, WARNING, DANGER,
    FONT_H2, FONT_H3, FONT_BODY, FONT_SMALL,
    add_hover_effect,
)

_SEVERITY_COLOR = {
    "CRITICAL": "#B71C1C",
    "HIGH":     "#D32F2F",
    "MEDIUM":   "#E65100",
    "LOW":      "#546E7A",
    "NONE":     SUCCESS,
}


def _fmt_time(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime("%d %b %Y  %I:%M %p")
    except Exception:
        return "—"


def _display_name(data: dict) -> str:
    vendor = data.get("device_vendor", "")
    model  = data.get("device_name", "")
    for v in (vendor, model):
        if v and v != "Unknown":
            name = f"{vendor} {model}".strip()
            return name if name != "Unknown Unknown" else "USB Drive"
    return "USB Drive"


class ScanPopup(tk.Tk):
    """
    Small floating popup that appears immediately after a scan completes.
    Both clean and infected scans trigger this window.
    """

    def __init__(self, data: dict, json_path: str) -> None:
        super().__init__()
        self._data      = data
        self._json_path = json_path

        self._threats       = data.get("threats", [])
        self._heur_hits     = data.get("heuristic_hits", [])
        self._total_threats = len(self._threats) + len(self._heur_hits)
        self._is_clean      = (self._total_threats == 0)
        self._severity      = data.get("overall_severity", "NONE")

        apply_theme(self)
        self._setup_window()
        self._build_ui()

    # ── Window setup ──────────────────────────────────────────────────────────

    def _setup_window(self) -> None:
        self.title("USB Security Scanner")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.attributes("-topmost", True)   # float above other windows

        actions_count = len(self._data.get("actions_taken", []))
        h = 340 if self._is_clean else 380 + actions_count * 22
        w = 460
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x  = (sw - w) // 2
        y  = (sh - h) // 2
        self.geometry(f"{w}x{h}+{x}+{y}")

    # ── UI Construction ───────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        d         = self._data
        device    = _display_name(d)
        device_id = d.get("device_id", "")
        files     = d.get("files_scanned", 0)
        duration  = d.get("end_time", 0) - d.get("start_time", 0)
        scan_time = _fmt_time(d.get("start_time", 0))
        actions   = d.get("actions_taken", [])

        # ── Header bar (packed first, anchored top) ────────────────────────
        hdr_color = SUCCESS if self._is_clean else DANGER
        hdr = tk.Frame(self, bg=hdr_color, pady=10)
        hdr.pack(fill="x", side="top")

        tk.Label(
            hdr, text="  🛡  USB Security Scanner",
            bg=hdr_color, fg=FG, font=FONT_H3,
        ).pack(side="left", padx=14)

        tk.Frame(self, bg="#2A2A2A", height=1).pack(fill="x", side="top")

        # ── Footer buttons (packed second, anchored bottom) ────────────────
        # Pack footer BEFORE body so it always gets space regardless of body height.
        tk.Frame(self, bg="#2A2A2A", height=1).pack(fill="x", side="bottom")
        btn_row = tk.Frame(self, bg=BG, pady=14)
        btn_row.pack(fill="x", padx=22, side="bottom")

        open_btn = tk.Button(
            btn_row, text="Open Report",
            bg=ACCENT, fg="#000000", font=FONT_H3,
            relief="flat", padx=18, pady=8, cursor="hand2",
            command=self._open_report,
        )
        open_btn.pack(side="left", padx=(0, 12))
        add_hover_effect(open_btn, "#00B8D4", ACCENT)

        close_btn = tk.Button(
            btn_row, text="Close",
            bg=PRIMARY, fg=FG, font=FONT_H3,
            relief="flat", padx=18, pady=8, cursor="hand2",
            command=self.destroy,
        )
        close_btn.pack(side="left")
        add_hover_effect(close_btn, "#283593", PRIMARY)

        # ── Scrollable body fills remaining space ──────────────────────────
        body = tk.Frame(self, bg=BG, padx=22, pady=14)
        body.pack(fill="both", expand=True, side="top")

        # Status headline
        if self._is_clean:
            icon, headline = "✅", "Scan Complete"
            headline_color = SUCCESS
        else:
            sev_label = self._severity if self._severity != "NONE" else "HIGH"
            icon, headline = "⚠", f"Threat Detected  [{sev_label}]"
            headline_color = _SEVERITY_COLOR.get(self._severity, DANGER)

        tk.Label(
            body,
            text=f" {icon}  {headline}",
            bg=BG, fg=headline_color, font=FONT_H2, anchor="w",
        ).pack(fill="x", pady=(0, 10))

        # Info rows
        def row(label: str, value: str, color: str = FG) -> None:
            f = tk.Frame(body, bg=BG)
            f.pack(fill="x", pady=2)
            tk.Label(f, text=f"{label}:", bg=BG, fg=FG2,
                     font=FONT_BODY, width=16, anchor="w").pack(side="left")
            tk.Label(f, text=value, bg=BG, fg=color,
                     font=FONT_BODY, anchor="w", wraplength=260, justify="left").pack(side="left")

        row("Device", device)
        if device_id:
            row("Device ID", device_id, FG2)
        row("Scan Time", scan_time)
        row("Duration", f"{duration:.1f} s")
        row("Files Scanned", str(files))
        row("Threats Found",
            "0 — USB is safe" if self._is_clean else str(self._total_threats),
            SUCCESS if self._is_clean else DANGER)

        if not self._is_clean:
            row("Status", "BLOCKED — Quarantined", DANGER)

        # Actions taken (infected)
        if actions:
            tk.Frame(body, bg="#2A2A2A", height=1).pack(fill="x", pady=8)
            tk.Label(body, text="Actions Taken:", bg=BG, fg=FG2,
                     font=FONT_BODY, anchor="w").pack(fill="x")
            for act in actions:
                tk.Label(
                    body, text=f"  ✔  {act}",
                    bg=BG, fg=WARNING, font=FONT_SMALL, anchor="w",
                ).pack(fill="x")

    # ── Actions ───────────────────────────────────────────────────────────────

    def _open_report(self) -> None:
        """Launch the full report viewer (main.py --results <json>) and close popup."""
        gui_script = os.path.join(PROJECT_ROOT, "main.py")
        try:
            subprocess.Popen([sys.executable, gui_script, "--results", self._json_path])
        except Exception as exc:
            print(f"Failed to open report: {exc}", file=sys.stderr)
        self.destroy()


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: popup.py <results_json_path>", file=sys.stderr)
        sys.exit(1)

    json_path = sys.argv[1]
    try:
        with open(json_path) as f:
            data = json.load(f)
    except Exception as exc:
        print(f"Cannot load results JSON ({json_path}): {exc}", file=sys.stderr)
        sys.exit(1)

    app = ScanPopup(data, json_path)
    app.mainloop()


if __name__ == "__main__":
    main()
