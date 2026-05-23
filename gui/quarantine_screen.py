"""
quarantine_screen.py — Quarantine Manager Screen (Screen 4 of 5).

Lists all currently quarantined files with:
  Columns: SHA256 Filename | Original Name | Date Quarantined | Threat | Source Device

Provides:
  - Restore button  — moves file back to original path (confirmation required)
  - Delete button   — permanently removes the file (double confirmation required)

All destructive actions use messagebox confirmation dialogs.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional

import modules.quarantine as quarantine
from gui.theme import (
    BG, FG, FG2, PRIMARY, ACCENT, DANGER, SUCCESS, WARNING,
    FONT_H2, FONT_H3, FONT_BODY, FONT_SMALL,
    add_hover_effect,
)


class QuarantineScreen(ttk.Frame):
    """
    Quarantine Manager — browse, restore, or delete quarantined threats.

    Args:
        parent:          Parent widget.
        quarantine_dir:  Path to the quarantine directory.
    """

    def __init__(
        self,
        parent: tk.Widget,
        quarantine_dir: str = "/var/quarantine/usb_scanner",
    ) -> None:
        super().__init__(parent, style="TFrame")
        self._quarantine_dir = quarantine_dir
        self._build_ui()
        self._load_entries()

    # ── UI Construction ──────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        """Build quarantine manager layout."""

        # Header
        banner = tk.Frame(self, bg=PRIMARY, pady=12)
        banner.pack(fill="x")
        tk.Label(banner, text="🔒  Quarantine Manager", bg=PRIMARY, fg=FG,
                 font=FONT_H2).pack()
        tk.Label(banner, text="Files moved here have been renamed to their SHA256 hash.",
                 bg=PRIMARY, fg=FG2, font=FONT_SMALL).pack()

        # Treeview
        tree_frame = tk.Frame(self, bg=BG)
        tree_frame.pack(fill="both", expand=True, padx=20, pady=14)

        cols = ("sha256", "original_name", "date", "threat", "source")
        self._tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                  style="Treeview", selectmode="browse")

        self._tree.heading("sha256",         text="SHA256 (quarantine filename)")
        self._tree.heading("original_name",  text="Original Name")
        self._tree.heading("date",           text="Date Quarantined")
        self._tree.heading("threat",         text="Threat")
        self._tree.heading("source",         text="Source Device")

        self._tree.column("sha256",        width=220, minwidth=100)
        self._tree.column("original_name", width=160, minwidth=80)
        self._tree.column("date",          width=160, minwidth=100)
        self._tree.column("threat",        width=160, minwidth=80)
        self._tree.column("source",        width=100, minwidth=60)

        sb = ttk.Scrollbar(tree_frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=sb.set)
        self._tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        # Button row
        btn_frame = tk.Frame(self, bg=BG, pady=10)
        btn_frame.pack(fill="x", padx=20)

        restore_btn = tk.Button(
            btn_frame,
            text="↩  Restore File",
            bg=WARNING, fg="#000000",
            font=FONT_H3, relief="flat",
            padx=16, pady=8, cursor="hand2",
            command=self._restore_selected,
        )
        restore_btn.pack(side="left", padx=(0, 10))
        add_hover_effect(restore_btn, "#FFB300", WARNING)

        delete_btn = tk.Button(
            btn_frame,
            text="✗  Delete Permanently",
            bg=DANGER, fg=FG,
            font=FONT_H3, relief="flat",
            padx=16, pady=8, cursor="hand2",
            command=self._delete_selected,
        )
        delete_btn.pack(side="left")
        add_hover_effect(delete_btn, "#B71C1C", DANGER)

        refresh_btn = tk.Button(
            btn_frame,
            text="↻  Refresh",
            bg=PRIMARY, fg=FG,
            font=FONT_H3, relief="flat",
            padx=16, pady=8, cursor="hand2",
            command=self._load_entries,
        )
        refresh_btn.pack(side="right")
        add_hover_effect(refresh_btn, "#283593", PRIMARY)

        # Footer count
        self._count_var = tk.StringVar(value="")
        tk.Label(self, textvariable=self._count_var, bg=BG, fg=FG2,
                 font=FONT_SMALL).pack(pady=(0, 6))

    # ── Data loading ─────────────────────────────────────────────────────────

    def _load_entries(self) -> None:
        """
        Reload the quarantine index and repopulate the treeview.

        Called on initial display and after any restore/delete action.
        """
        # Clear existing rows
        for row in self._tree.get_children():
            self._tree.delete(row)

        entries = quarantine.list_quarantine(self._quarantine_dir)

        for entry in entries:
            sha = entry.get("sha256", "")
            # Truncate long hash for display; full hash stored as iid
            sha_display = sha[:16] + "…" if len(sha) > 16 else sha
            self._tree.insert("", "end", iid=sha, values=(
                sha_display,
                entry.get("original_name", "—"),
                entry.get("date_quarantined", "—")[:19].replace("T", " "),
                entry.get("threat_name", "—"),
                entry.get("source_device", "—"),
            ))

        count = len(entries)
        self._count_var.set(f"{count} file(s) in quarantine")

    # ── Actions ──────────────────────────────────────────────────────────────

    def _get_selected_sha(self) -> Optional[str]:
        """
        Return the full SHA256 of the selected treeview row, or None if
        nothing is selected.
        """
        selection = self._tree.selection()
        if not selection:
            messagebox.showwarning("No Selection", "Please select a file first.")
            return None
        # The iid is the full SHA256 hash (set during insert)
        return selection[0]

    def _restore_selected(self) -> None:
        """
        Restore the selected quarantined file to its original location.

        Requires a single confirmation dialog before proceeding, because
        restoring a malicious file could be dangerous.
        """
        sha = self._get_selected_sha()
        if sha is None:
            return

        confirmed = messagebox.askyesno(
            "Confirm Restore",
            f"Are you sure you want to restore this file?\n\n"
            f"SHA256: {sha[:32]}…\n\n"
            f"WARNING: Only restore files you are certain are safe.",
            icon="warning",
        )
        if not confirmed:
            return

        success = quarantine.restore_file(sha, self._quarantine_dir)

        if success:
            messagebox.showinfo("Restored", "File successfully restored to its original location.")
        else:
            messagebox.showerror("Restore Failed",
                                 "Could not restore the file.\n"
                                 "Check /var/log/usb_scanner.log for details.")
        self._load_entries()  # refresh the list

    def _delete_selected(self) -> None:
        """
        Permanently delete the selected quarantined file.

        Requires TWO confirmation dialogs because this action is irreversible.
        """
        sha = self._get_selected_sha()
        if sha is None:
            return

        # First confirmation
        first = messagebox.askyesno(
            "Confirm Delete",
            f"Permanently delete this quarantined file?\n\nSHA256: {sha[:32]}…\n\n"
            f"This action CANNOT be undone.",
            icon="warning",
        )
        if not first:
            return

        # Second confirmation — user must explicitly choose 'Yes' twice
        second = messagebox.askyesno(
            "Final Confirmation",
            "This will permanently erase the file from disk.\n\nAre you absolutely sure?",
            icon="error",
        )
        if not second:
            return

        success = quarantine.delete_quarantined_file(sha, self._quarantine_dir)

        if success:
            messagebox.showinfo("Deleted", "File permanently deleted.")
        else:
            messagebox.showerror("Delete Failed",
                                 "Could not delete the file.\n"
                                 "Check /var/log/usb_scanner.log for details.")
        self._load_entries()  # refresh the list
