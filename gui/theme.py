"""
theme.py — Centralised color palette, fonts, and ttk style configuration.

All hex color values are defined once here.  Every screen imports from
this module so the palette can be changed in a single place.

Color palette (from project requirements §4.1):
  PRIMARY    #1A237E  Deep Navy       — header / title bars
  ACCENT     #00E5FF  Electric Cyan   — buttons / highlights
  SUCCESS    #00C853  Vivid Green     — clean files
  WARNING    #FFC107  Amber           — suspicious files
  DANGER     #D32F2F  Crimson Red     — infected files
  BG         #263238  Soft Charcoal   — window background (dark theme)
  FG         #FFFFFF  White           — primary text
  FG2        #ECEFF1  Light Gray      — secondary text
"""

import tkinter as tk
from tkinter import ttk

# ── Palette constants ────────────────────────────────────────────────────────
PRIMARY  = "#1A237E"
ACCENT   = "#00E5FF"
SUCCESS  = "#00C853"
WARNING  = "#FFC107"
DANGER   = "#D32F2F"
BG       = "#263238"
FG       = "#FFFFFF"
FG2      = "#ECEFF1"

# Slightly lighter navy for hover states on header buttons
PRIMARY_HOVER = "#283593"

# Cyan with reduced opacity simulation for hover on accent buttons
ACCENT_HOVER = "#00B8D4"

# Font definitions — tuples used directly in Tkinter widget config
FONT_TITLE  = ("Segoe UI", 22, "bold")
FONT_H2     = ("Segoe UI", 14, "bold")
FONT_H3     = ("Segoe UI", 11, "bold")
FONT_BODY   = ("Segoe UI", 10)
FONT_SMALL  = ("Segoe UI", 9)
FONT_MONO   = ("Courier New", 10)


def apply_theme(root: tk.Tk) -> ttk.Style:
    """
    Apply the dark theme to a Tk root window and return a configured ttk.Style.

    Call this once, immediately after creating the root window, before
    constructing any widgets.

    Args:
        root: The Tkinter root Tk() instance.

    Returns:
        The ttk.Style object (in case callers need to configure extra styles).
    """
    root.configure(bg=BG)  # set window background to charcoal

    style = ttk.Style(root)

    # 'clam' is the most customisable built-in ttk theme
    style.theme_use("clam")

    # ── TFrame ────────────────────────────────────────────────────────────────
    style.configure("TFrame", background=BG)

    # Nav panel frame — slightly lighter than window bg for contrast
    style.configure("Nav.TFrame", background=PRIMARY)

    # Card frame — used for summary cards on the Home screen
    style.configure("Card.TFrame", background="#37474F", relief="flat")

    # ── TLabel ───────────────────────────────────────────────────────────────
    style.configure("TLabel", background=BG, foreground=FG, font=FONT_BODY)
    style.configure("Title.TLabel", background=PRIMARY, foreground=FG,
                    font=FONT_TITLE, padding=(20, 10))
    style.configure("H2.TLabel", background=BG, foreground=FG, font=FONT_H2)
    style.configure("H3.TLabel", background=BG, foreground=FG2, font=FONT_H3)
    style.configure("Nav.TLabel", background=PRIMARY, foreground=FG2, font=FONT_H3)
    style.configure("Status.TLabel", background="#1C2C33", foreground=FG2,
                    font=FONT_SMALL, padding=(8, 4))
    style.configure("Success.TLabel", background=BG, foreground=SUCCESS, font=FONT_BODY)
    style.configure("Warning.TLabel", background=BG, foreground=WARNING, font=FONT_BODY)
    style.configure("Danger.TLabel",  background=BG, foreground=DANGER,  font=FONT_BODY)

    # ── TButton ──────────────────────────────────────────────────────────────
    style.configure(
        "Accent.TButton",
        background=ACCENT, foreground="#000000",
        font=FONT_H3, padding=(12, 6), relief="flat",
    )
    style.map("Accent.TButton",
              background=[("active", ACCENT_HOVER), ("pressed", ACCENT_HOVER)])

    style.configure(
        "Danger.TButton",
        background=DANGER, foreground=FG,
        font=FONT_H3, padding=(12, 6), relief="flat",
    )
    style.map("Danger.TButton",
              background=[("active", "#B71C1C"), ("pressed", "#B71C1C")])

    style.configure(
        "Nav.TButton",
        background=PRIMARY, foreground=FG2,
        font=FONT_BODY, padding=(10, 8), relief="flat", anchor="w",
    )
    style.map("Nav.TButton",
              background=[("active", PRIMARY_HOVER), ("pressed", PRIMARY_HOVER)])

    # ── TProgressbar ─────────────────────────────────────────────────────────
    # Style the progress bar trough (empty) charcoal, filled part cyan
    style.configure(
        "Cyan.Horizontal.TProgressbar",
        troughcolor="#37474F",
        background=ACCENT,
        thickness=18,
    )

    # ── Treeview (used in Results, Quarantine, History screens) ──────────────
    style.configure(
        "Treeview",
        background="#37474F",
        foreground=FG,
        fieldbackground="#37474F",
        rowheight=26,
        font=FONT_BODY,
    )
    style.configure(
        "Treeview.Heading",
        background=PRIMARY,
        foreground=FG,
        font=FONT_H3,
        relief="flat",
    )
    style.map("Treeview",
              background=[("selected", ACCENT)],
              foreground=[("selected", "#000000")])

    # ── TScrollbar ───────────────────────────────────────────────────────────
    style.configure("TScrollbar", background="#37474F", troughcolor=BG, relief="flat")

    # ── TSeparator ───────────────────────────────────────────────────────────
    style.configure("TSeparator", background="#546E7A")

    return style


def add_hover_effect(
    widget: tk.Widget,
    enter_bg: str,
    leave_bg: str,
    enter_fg: str = None,
    leave_fg: str = None,
) -> None:
    """
    Bind Enter/Leave events to change a widget's background (and optionally
    foreground) color on mouse hover.

    Args:
        widget:    The Tkinter widget to bind.
        enter_bg:  Background color to apply on mouse-enter.
        leave_bg:  Background color to restore on mouse-leave.
        enter_fg:  Optional foreground color on mouse-enter.
        leave_fg:  Optional foreground color on mouse-leave.
    """
    def on_enter(event):  # noqa: ANN001 — event is a Tk event object
        widget.configure(background=enter_bg)
        if enter_fg:
            widget.configure(foreground=enter_fg)

    def on_leave(event):
        widget.configure(background=leave_bg)
        if leave_fg:
            widget.configure(foreground=leave_fg)

    widget.bind("<Enter>", on_enter)
    widget.bind("<Leave>", on_leave)
