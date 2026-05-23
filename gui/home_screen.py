"""
home_screen.py — Home Screen (Screen 1 of 5).

Shows:
  - Application title banner
  - Service status indicator (green dot / red dot)
  - 'Scan Now' manual trigger button
  - Recent scan summary card

The status indicator is refreshed every 3 seconds by checking whether
the daemon PID file exists and whether clamav-daemon is running.
"""

import os
import subprocess
import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional

from gui.theme import (
    BG, FG, FG2, PRIMARY, ACCENT, SUCCESS, DANGER, WARNING,
    FONT_TITLE, FONT_H2, FONT_H3, FONT_BODY, FONT_SMALL,
    add_hover_effect,
)

# PID file written by daemon.py when it starts
DAEMON_PID_FILE = "/var/run/usb_scanner.pid"


def _daemon_running() -> bool:
    """
    Return True if the usb-scanner daemon process appears to be running.

    Strategy:
      1. Check for the PID file.
      2. If found, verify the process actually exists with `kill -0 <pid>`.

    Returns:
        True if the daemon is live, False otherwise.
    """
    if not os.path.exists(DAEMON_PID_FILE):
        return False
    try:
        with open(DAEMON_PID_FILE) as f:
            pid = int(f.read().strip())
        # kill -0 does NOT send a signal; it only checks if the process exists
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def _clamd_running() -> bool:
    """
    Return True if the clamav-daemon systemd service is active.

    We call `systemctl is-active` which exits 0 on active, non-zero otherwise.
    """
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "clamav-daemon"],
            capture_output=True, text=True, timeout=3
        )
        return result.stdout.strip() == "active"
    except Exception:  # noqa: BLE001
        return False


class HomeScreen(ttk.Frame):
    """
    The Home screen — the first screen the user sees on launch.

    Args:
        parent:         The parent widget (the main content area frame).
        on_scan_now:    Callback invoked when the user clicks 'Scan Now'.
        last_scan_info: Optional dict with keys 'date', 'device', 'files',
                        'threats' to populate the recent scan card.
    """

    def __init__(
        self,
        parent: tk.Widget,
        on_scan_now: Callable[[], None],
        last_scan_info: Optional[dict] = None,
    ) -> None:
        super().__init__(parent, style="TFrame")
        self._on_scan_now = on_scan_now
        self._last_scan = last_scan_info or {}
        self._build_ui()
        # Start the periodic status refresh loop
        self._refresh_status()

    # ── UI Construction ──────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        """Build and grid all child widgets for the Home screen."""

        # ── Title banner ────────────────────────────────────────────────────
        banner = tk.Frame(self, bg=PRIMARY, pady=18)
        banner.pack(fill="x")

        tk.Label(
            banner,
            text="🛡  USB Malware Scanner [0116]",
            bg=PRIMARY, fg=FG,
            font=FONT_TITLE,
        ).pack()

        tk.Label(
            banner,
            text="Real-time USB threat detection powered by ClamAV",
            bg=PRIMARY, fg=FG2,
            font=FONT_SMALL,
        ).pack(pady=(0, 6))

        # ── Status row ──────────────────────────────────────────────────────
        status_frame = tk.Frame(self, bg=BG, pady=14)
        status_frame.pack(fill="x", padx=30)

        # Daemon status
        self._daemon_dot = tk.Label(status_frame, text="●", bg=BG, font=("Segoe UI", 18))
        self._daemon_dot.grid(row=0, column=0, padx=(0, 6))
        self._daemon_label = tk.Label(status_frame, text="Scanner Daemon", bg=BG, fg=FG2,
                                      font=FONT_BODY)
        self._daemon_label.grid(row=0, column=1, padx=(0, 30), sticky="w")

        # ClamAV daemon status
        self._clamd_dot = tk.Label(status_frame, text="●", bg=BG, font=("Segoe UI", 18))
        self._clamd_dot.grid(row=0, column=2, padx=(0, 6))
        self._clamd_label = tk.Label(status_frame, text="ClamAV Daemon", bg=BG, fg=FG2,
                                     font=FONT_BODY)
        self._clamd_label.grid(row=0, column=3, sticky="w")

        # ── Scan Now button ─────────────────────────────────────────────────
        btn_frame = tk.Frame(self, bg=BG)
        btn_frame.pack(pady=20)

        scan_btn = tk.Button(
            btn_frame,
            text="🔍  Scan Now",
            bg=ACCENT, fg="#000000",
            font=FONT_H2,
            relief="flat",
            padx=28, pady=12,
            cursor="hand2",
            command=self._on_scan_now,
        )
        scan_btn.pack()
        # Hover effect: darken cyan on mouse-enter
        add_hover_effect(scan_btn, "#00B8D4", ACCENT)

        # ── Recent scan card ────────────────────────────────────────────────
        card = tk.Frame(self, bg="#37474F", padx=20, pady=16, relief="flat",
                        highlightthickness=1, highlightbackground="#546E7A")
        card.pack(fill="x", padx=30, pady=(10, 0))

        tk.Label(card, text="📊  Most Recent Scan", bg="#37474F", fg=ACCENT,
                 font=FONT_H3).grid(row=0, column=0, columnspan=2, sticky="w",
                                    pady=(0, 8))

        # Use stored last scan data if available; show placeholders otherwise
        date_val  = self._last_scan.get("date",    "No scans yet")
        dev_val   = self._last_scan.get("device",  "—")
        files_val = self._last_scan.get("files",   "—")
        thr_val   = self._last_scan.get("threats", "—")

        def row(parent, r, label, value, value_fg=FG):
            tk.Label(parent, text=label, bg="#37474F", fg=FG2,
                     font=FONT_SMALL).grid(row=r, column=0, sticky="w", padx=(0, 16))
            tk.Label(parent, text=value, bg="#37474F", fg=value_fg,
                     font=FONT_BODY).grid(row=r, column=1, sticky="w")

        row(card, 1, "Date:",         date_val)
        row(card, 2, "Device:",       dev_val)
        row(card, 3, "Files Scanned:", str(files_val))

        # Color-code threat count
        thr_color = DANGER if (str(thr_val) not in ("—", "0")) else SUCCESS
        row(card, 4, "Threats Found:", str(thr_val), value_fg=thr_color)

        # ── Tip label ───────────────────────────────────────────────────────
        tk.Label(
            self,
            text="Insert a USB drive to trigger an automatic scan.",
            bg=BG, fg=FG2, font=FONT_SMALL,
        ).pack(pady=(20, 0))

    # ── Status refresh ───────────────────────────────────────────────────────

    def _refresh_status(self) -> None:
        """
        Update the status indicator dots and schedule the next refresh.

        Called initially from __init__ and then every 3000 ms via Tk's
        after() scheduler.  Uses green (SUCCESS) for running and red (DANGER)
        for stopped.
        """
        daemon_ok = _daemon_running()
        clamd_ok  = _clamd_running()

        self._daemon_dot.configure(fg=SUCCESS if daemon_ok else DANGER)
        self._daemon_label.configure(
            fg=FG if daemon_ok else DANGER,
            text="Scanner Daemon  ✓" if daemon_ok else "Scanner Daemon  ✗",
        )

        self._clamd_dot.configure(fg=SUCCESS if clamd_ok else DANGER)
        self._clamd_label.configure(
            fg=FG if clamd_ok else DANGER,
            text="ClamAV Daemon  ✓" if clamd_ok else "ClamAV Daemon  ✗",
        )

        # Schedule next refresh in 3 seconds (3000 milliseconds)
        self.after(3000, self._refresh_status)
