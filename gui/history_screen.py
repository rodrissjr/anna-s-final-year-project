"""
history_screen.py — Scan History Screen (Screen 5 of 5).

Lists all past scans from the SQLite database.
Columns: Date | Device | Files Scanned | Threats Found

Double-clicking a row opens the full saved report in a scrollable text viewer.
"""

import os
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

import modules.database as database
from gui.theme import (
    BG, FG, FG2, PRIMARY, ACCENT, SUCCESS, WARNING, DANGER,
    FONT_H2, FONT_H3, FONT_BODY, FONT_SMALL, FONT_MONO,
    add_hover_effect,
)


class HistoryScreen(ttk.Frame):
    """
    Scan History — browse all past scans logged in the SQLite database.

    Args:
        parent:   Parent widget.
        db_path:  Path to the SQLite database file.
    """

    def __init__(
        self,
        parent: tk.Widget,
        db_path: str = "",
    ) -> None:
        super().__init__(parent, style="TFrame")
        self._db_path = db_path or database.DEFAULT_DB_PATH
        self._build_ui()
        self._load_history()

    # ── UI Construction ──────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        """Build the history screen layout."""

        # Header
        banner = tk.Frame(self, bg=PRIMARY, pady=12)
        banner.pack(fill="x")
        tk.Label(banner, text="📊  Scan History", bg=PRIMARY, fg=FG,
                 font=FONT_H2).pack()
        tk.Label(banner, text="Double-click a row to view the full report.",
                 bg=PRIMARY, fg=FG2, font=FONT_SMALL).pack()

        # Treeview
        tree_frame = tk.Frame(self, bg=BG)
        tree_frame.pack(fill="both", expand=True, padx=20, pady=14)

        cols = ("date", "device", "mount", "files", "infected", "suspicious", "duration")
        self._tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                  style="Treeview", selectmode="browse")

        self._tree.heading("date",       text="Date")
        self._tree.heading("device",     text="Device")
        self._tree.heading("mount",      text="Mount Point")
        self._tree.heading("files",      text="Files")
        self._tree.heading("infected",   text="Infected")
        self._tree.heading("suspicious", text="Suspicious")
        self._tree.heading("duration",   text="Duration (s)")

        self._tree.column("date",       width=155)
        self._tree.column("device",     width=90)
        self._tree.column("mount",      width=160)
        self._tree.column("files",      width=60,  anchor="center")
        self._tree.column("infected",   width=70,  anchor="center")
        self._tree.column("suspicious", width=80,  anchor="center")
        self._tree.column("duration",   width=90,  anchor="center")

        sb = ttk.Scrollbar(tree_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=sb.set)
        self._tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        # Color tags for rows with threats
        self._tree.tag_configure("has_infected",  background="#4A0000")
        self._tree.tag_configure("has_suspicious", background="#3A2C00")

        # Double-click binding to open full report
        self._tree.bind("<Double-1>", self._open_report)

        # Button row
        btn_frame = tk.Frame(self, bg=BG, pady=8)
        btn_frame.pack(fill="x", padx=20)

        open_btn = tk.Button(
            btn_frame,
            text="📄  Open Report",
            bg=ACCENT, fg="#000000",
            font=FONT_H3, relief="flat",
            padx=16, pady=8, cursor="hand2",
            command=self._open_selected_report,
        )
        open_btn.pack(side="left", padx=(0, 10))
        add_hover_effect(open_btn, "#00B8D4", ACCENT)

        refresh_btn = tk.Button(
            btn_frame,
            text="↻  Refresh",
            bg=PRIMARY, fg=FG,
            font=FONT_H3, relief="flat",
            padx=16, pady=8, cursor="hand2",
            command=self._load_history,
        )
        refresh_btn.pack(side="left")
        add_hover_effect(refresh_btn, "#283593", PRIMARY)

        self._count_var = tk.StringVar(value="")
        tk.Label(self, textvariable=self._count_var, bg=BG, fg=FG2,
                 font=FONT_SMALL).pack(pady=(0, 6))

    # ── Data loading ─────────────────────────────────────────────────────────

    def _load_history(self) -> None:
        """Fetch all scan records from SQLite and populate the treeview."""
        for row in self._tree.get_children():
            self._tree.delete(row)

        records = database.fetch_all_scans(self._db_path)

        for rec in records:
            infected   = rec.get("infected_count", 0)
            suspicious = rec.get("suspicious_count", 0)

            # Choose tag based on severity
            if infected > 0:
                tag = ("has_infected",)
            elif suspicious > 0:
                tag = ("has_suspicious",)
            else:
                tag = ()

            # Use rec['id'] as iid so we can look up the record on double-click
            self._tree.insert("", "end", iid=str(rec["id"]), values=(
                rec.get("scan_date", "")[:19].replace("T", " "),
                rec.get("device_node", "—"),
                rec.get("mount_point", "—"),
                rec.get("files_scanned", 0),
                infected,
                suspicious,
                f"{rec.get('duration_sec', 0.0):.2f}",
            ), tags=tag)

        self._count_var.set(f"{len(records)} scan(s) in history")

    # ── Report viewer ────────────────────────────────────────────────────────

    def _open_selected_report(self) -> None:
        """Open the report for the currently selected row."""
        selection = self._tree.selection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select a scan row first.")
            return
        self._open_report_by_id(int(selection[0]))

    def _open_report(self, event: tk.Event) -> None:
        """Handle double-click on a treeview row."""
        item = self._tree.identify_row(event.y)
        if item:
            self._open_report_by_id(int(item))

    def _open_report_by_id(self, scan_id: int) -> None:
        """
        Fetch the scan record and open its saved .txt report in a text viewer.

        Args:
            scan_id: The integer primary key of the scan in the database.
        """
        record = database.fetch_scan_by_id(scan_id, self._db_path)
        if not record:
            messagebox.showerror("Error", f"Could not load scan record ID {scan_id}.")
            return

        report_path = record.get("report_path", "")

        if not report_path or not os.path.exists(report_path):
            messagebox.showwarning(
                "Report Not Found",
                f"The saved report file could not be found:\n{report_path}",
            )
            return

        # Open report content in a new Toplevel window
        self._show_report_window(report_path)

    def _show_report_window(self, report_path: str) -> None:
        """
        Display the content of a .txt report file in a scrollable dialog.

        Args:
            report_path: Absolute path to the report file.
        """
        try:
            with open(report_path, "r") as f:
                content = f.read()
        except OSError as err:
            messagebox.showerror("Read Error", f"Cannot open report:\n{err}")
            return

        # Create a modal Toplevel window for the report viewer
        win = tk.Toplevel(self)
        win.title(f"Report — {os.path.basename(report_path)}")
        win.configure(bg=BG)
        win.geometry("740x540")
        win.grab_set()  # make the window modal (blocks interaction with parent)

        tk.Label(win, text=f"📄  {os.path.basename(report_path)}",
                 bg=PRIMARY, fg=FG, font=FONT_H3, pady=8).pack(fill="x")

        # ScrolledText is a convenience widget combining Text + Scrollbar
        text_area = scrolledtext.ScrolledText(
            win,
            bg="#1C2C33", fg=FG, insertbackground=FG,
            font=FONT_MONO, wrap="none",
            padx=10, pady=8,
        )
        text_area.pack(fill="both", expand=True, padx=10, pady=10)
        text_area.insert("1.0", content)
        text_area.configure(state="disabled")  # read-only

        close_btn = tk.Button(
            win, text="Close", bg=PRIMARY, fg=FG,
            font=FONT_H3, relief="flat",
            padx=16, pady=6, cursor="hand2",
            command=win.destroy,
        )
        close_btn.pack(pady=(0, 10))
