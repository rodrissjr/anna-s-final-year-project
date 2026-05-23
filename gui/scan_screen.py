"""
scan_screen.py — Scan Progress Screen (Screen 2 of 5).

Shown automatically when a scan starts.  Displays:
  - Real-time progress bar (indeterminate while scanning, determinate at end)
  - Label showing the currently scanned file path
  - Files-per-second counter
  - Elapsed time counter (updated every second)
  - Cancel button

The actual scan runs in a background thread (in scanner.py).  This screen
receives updates via the update_progress() method, which the thread calls
through a thread-safe after() dispatch.
"""

import time
import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional

from gui.theme import (
    BG, FG, FG2, PRIMARY, ACCENT, DANGER, WARNING,
    FONT_H2, FONT_H3, FONT_BODY, FONT_SMALL, FONT_MONO,
    add_hover_effect,
)


class ScanScreen(ttk.Frame):
    """
    Real-time scan progress display.

    Args:
        parent:        The parent widget (main content frame).
        on_cancel:     Callback invoked when the user clicks Cancel.
        mount_point:   The USB directory being scanned (shown as subtitle).
    """

    def __init__(
        self,
        parent: tk.Widget,
        on_cancel: Callable[[], None],
        mount_point: str = "",
    ) -> None:
        super().__init__(parent, style="TFrame")
        self._on_cancel = on_cancel
        self._mount_point = mount_point
        self._start_time = time.time()
        self._files_seen = 0       # counter for files-per-second calculation
        self._last_fps_time = time.time()
        self._last_fps_count = 0
        self._scanning = True
        self._build_ui()
        # Start the elapsed-time ticker
        self._tick()

    # ── UI Construction ──────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        """Build all widgets for the scan progress screen."""

        # Banner
        banner = tk.Frame(self, bg=PRIMARY, pady=14)
        banner.pack(fill="x")
        tk.Label(banner, text="🔍  Scanning USB Device", bg=PRIMARY, fg=FG,
                 font=FONT_H2).pack()
        tk.Label(banner, text=self._mount_point or "Detecting mount point…",
                 bg=PRIMARY, fg=FG2, font=FONT_SMALL).pack(pady=(2, 0))

        body = tk.Frame(self, bg=BG, padx=30)
        body.pack(fill="both", expand=True, pady=20)

        # ── Progress bar ────────────────────────────────────────────────────
        tk.Label(body, text="Scan Progress", bg=BG, fg=FG2, font=FONT_H3).pack(
            anchor="w", pady=(0, 4))
        self._progress = ttk.Progressbar(
            body,
            style="Cyan.Horizontal.TProgressbar",
            mode="indeterminate",   # indeterminate = animated bouncing bar
            length=500,
        )
        self._progress.pack(fill="x")
        self._progress.start(10)   # animate at 10ms per step

        # ── Currently scanned file ──────────────────────────────────────────
        tk.Label(body, text="Current File:", bg=BG, fg=FG2, font=FONT_SMALL).pack(
            anchor="w", pady=(16, 2))
        self._current_file_var = tk.StringVar(value="Waiting for scanner…")
        tk.Label(
            body,
            textvariable=self._current_file_var,
            bg=BG, fg=ACCENT,
            font=FONT_MONO,
            wraplength=580, anchor="w",
        ).pack(anchor="w")

        # ── Stats row ───────────────────────────────────────────────────────
        stats = tk.Frame(body, bg=BG)
        stats.pack(fill="x", pady=(18, 0))

        # Elapsed time
        tk.Label(stats, text="Elapsed:", bg=BG, fg=FG2,
                 font=FONT_SMALL).grid(row=0, column=0, sticky="w", padx=(0, 6))
        self._elapsed_var = tk.StringVar(value="0.0s")
        tk.Label(stats, textvariable=self._elapsed_var, bg=BG, fg=FG,
                 font=FONT_BODY).grid(row=0, column=1, sticky="w", padx=(0, 30))

        # Files per second
        tk.Label(stats, text="Files/sec:", bg=BG, fg=FG2,
                 font=FONT_SMALL).grid(row=0, column=2, sticky="w", padx=(0, 6))
        self._fps_var = tk.StringVar(value="—")
        tk.Label(stats, textvariable=self._fps_var, bg=BG, fg=FG,
                 font=FONT_BODY).grid(row=0, column=3, sticky="w", padx=(0, 30))

        # Files counted
        tk.Label(stats, text="Files seen:", bg=BG, fg=FG2,
                 font=FONT_SMALL).grid(row=0, column=4, sticky="w", padx=(0, 6))
        self._files_var = tk.StringVar(value="0")
        tk.Label(stats, textvariable=self._files_var, bg=BG, fg=FG,
                 font=FONT_BODY).grid(row=0, column=5, sticky="w")

        # ── Status message ──────────────────────────────────────────────────
        self._status_var = tk.StringVar(value="ClamAV daemon scan in progress…")
        tk.Label(body, textvariable=self._status_var, bg=BG, fg=FG2,
                 font=FONT_SMALL).pack(anchor="w", pady=(12, 0))

        # ── Cancel button ───────────────────────────────────────────────────
        self._cancel_btn = tk.Button(
            body,
            text="✗  Cancel Scan",
            bg=DANGER, fg=FG,
            font=FONT_H3,
            relief="flat",
            padx=20, pady=8,
            cursor="hand2",
            command=self._handle_cancel,
        )
        self._cancel_btn.pack(pady=(24, 0), anchor="w")
        add_hover_effect(self._cancel_btn, "#B71C1C", DANGER)

    # ── Public update API (called from scanner thread via after()) ────────────

    def update_progress(self, current_file: str, elapsed: float) -> None:
        """
        Update the currently-scanned file label and increment the file counter.

        This method is called from the scanning worker thread, but Tkinter
        is not thread-safe.  The caller (daemon.py) must dispatch this via
        root.after(0, scan_screen.update_progress, ...) to ensure it runs
        on the main thread.

        Args:
            current_file: The file path ClamAV just reported.
            elapsed:      Seconds since the scan started.
        """
        # Truncate very long paths for display
        display = current_file if len(current_file) <= 70 else "…" + current_file[-67:]
        self._current_file_var.set(display)
        self._elapsed_var.set(f"{elapsed:.1f}s")

        # Count files for the fps calculation
        self._files_seen += 1
        self._files_var.set(str(self._files_seen))

        # Update files-per-second every 20 files
        if self._files_seen % 20 == 0:
            now = time.time()
            delta_t = now - self._last_fps_time
            delta_f = self._files_seen - self._last_fps_count
            if delta_t > 0:
                fps = delta_f / delta_t
                self._fps_var.set(f"{fps:.1f}")
                self._last_fps_time = now
                self._last_fps_count = self._files_seen

    def set_status(self, message: str) -> None:
        """
        Update the status message label (e.g. 'Fallback to clamscan…').

        Args:
            message: Text to display.
        """
        self._status_var.set(message)

    def scan_finished(self) -> None:
        """
        Update the UI to reflect that the scan has completed.

        Stops the progress bar animation, sets it to full, disables the
        cancel button, and updates the status label.
        """
        self._scanning = False
        self._progress.stop()
        # Switch to determinate mode and fill to 100%
        self._progress.configure(mode="determinate", value=100)
        self._status_var.set("✓  Scan complete — preparing results…")
        self._cancel_btn.configure(state="disabled", text="✓  Scan Complete")
        self._current_file_var.set("Done.")

    # ── Internal helpers ─────────────────────────────────────────────────────

    def _handle_cancel(self) -> None:
        """Disable the cancel button immediately to prevent double-clicks."""
        self._cancel_btn.configure(state="disabled", text="Cancelling…")
        self._on_cancel()

    def _tick(self) -> None:
        """
        Update the elapsed time label every second.

        Uses Tkinter's after() to schedule itself repeatedly without
        blocking the main thread.
        """
        if self._scanning:
            elapsed = time.time() - self._start_time
            self._elapsed_var.set(f"{elapsed:.1f}s")
            # Schedule next tick in 1000 ms (1 second)
            self.after(1000, self._tick)
