"""
main.py — GUI launcher for USB Malware Scanner [0116].

Run as the logged-in user (not root).  The daemon (daemon.py, run as root)
spawns this script when a scan completes and threats are found, or the user
can launch it manually:

    python3 main.py                        # open to Home screen
    python3 main.py --results <json_path>  # open directly to Results screen

The application window contains:
  - A left-side navigation panel with five screen buttons
  - A main content area that swaps between screen frames
  - A persistent status bar at the bottom

Navigation:
  1. Home
  2. Scan Progress  (shown automatically during a scan)
  3. Results        (shown automatically after a scan)
  4. Quarantine Manager
  5. Scan History
"""

import argparse
import json
import logging
import os
import sys
import threading
import tkinter as tk
from tkinter import messagebox

# Ensure project root is on sys.path so 'gui' and 'modules' packages import.
PROJECT_ROOT = os.path.dirname(os.path.realpath(__file__))
for _p in (PROJECT_ROOT, os.path.dirname(PROJECT_ROOT)):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)

from gui.theme import (
    apply_theme, BG, FG, FG2, PRIMARY, ACCENT, SUCCESS, DANGER,
    FONT_TITLE, FONT_H3, FONT_SMALL, FONT_BODY, add_hover_effect,
)
from gui.home_screen       import HomeScreen
from gui.scan_screen       import ScanScreen
from gui.results_screen    import ResultsScreen
from gui.quarantine_screen import QuarantineScreen
from gui.history_screen    import HistoryScreen

import modules.database  as database
import modules.scanner   as scanner_mod
import modules.heuristic as heuristic
import modules.quarantine as quarantine_mod
import modules.reporter  as reporter

# ── Logging setup ────────────────────────────────────────────────────────────
_log_handlers: list = [logging.StreamHandler(sys.stderr)]
try:
    _log_handlers.insert(0, logging.FileHandler("/var/log/usb_scanner.log", mode="a"))
except PermissionError:
    pass  # GUI runs as non-root; fall back to stderr only

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=_log_handlers,
)
logger = logging.getLogger("main")

# ── Settings loader ───────────────────────────────────────────────────────────
_SETTINGS_PATH = os.path.join(PROJECT_ROOT, "config", "settings.json")


def _load_settings() -> dict:
    """Load config/settings.json and return the dict, or defaults on failure."""
    defaults = {
        "quarantine_dir": "/var/quarantine/usb_scanner",
        "report_dir": os.path.expanduser("~/.usb_scanner/reports"),
        "db_path": os.path.expanduser("~/.usb_scanner/history.db"),
        "scan_timeout_seconds": 120,
        "clamdscan_socket": "/var/run/clamav/clamd.ctl",
        "clamd_fallback": True,
    }
    try:
        with open(_SETTINGS_PATH) as f:
            cfg = json.load(f)
        # Expand ~ in path values
        for key in ("quarantine_dir", "report_dir", "db_path", "log_file"):
            if key in cfg:
                cfg[key] = os.path.expanduser(cfg[key])
        return {**defaults, **cfg}
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not load settings.json (%s); using defaults", exc)
        return defaults


# ── Main Application Window ───────────────────────────────────────────────────

class App(tk.Tk):
    """
    Root Tkinter window for USB Malware Scanner.

    Manages the navigation panel and content area frame switching.
    """

    # Labels and identifiers for each screen
    _NAV_ITEMS = [
        ("🏠  Home",             "home"),
        ("🔍  Scan Progress",    "scan"),
        ("📋  Results",          "results"),
        ("🔒  Quarantine",       "quarantine"),
        ("📊  History",          "history"),
    ]

    def __init__(self, settings: dict, open_to: str = "home",
                 results_data: dict = None) -> None:
        """
        Args:
            settings:     Loaded config dict.
            open_to:      Screen name to show on startup ('home', 'results', …).
            results_data: Pre-loaded results dict when opening from daemon spawn.
        """
        super().__init__()

        self._settings = settings
        self._current_screen = None  # name of the active screen
        self._screen_frames: dict[str, tk.Frame] = {}  # cached screen widgets
        self._active_scan: scanner_mod.Scanner = None  # running Scanner instance
        self._pending_results: dict = results_data or {}

        # ── Window setup ─────────────────────────────────────────────────────
        self.title("USB Malware Scanner [0116]")
        # Use a larger window when results are ready so the full report is visible
        if results_data:
            self.geometry("1280x900")
            try:
                self.state("zoomed")  # maximize on Linux/X11
            except Exception:
                pass
        else:
            self.geometry("900x620")
        self.minsize(760, 500)
        self.configure(bg=BG)

        # Apply the dark theme to all ttk widgets
        self._style = apply_theme(self)

        # Initialise the SQLite database (creates tables if they don't exist)
        database.initialise_db(settings["db_path"])

        # ── Layout ───────────────────────────────────────────────────────────
        # Top application bar
        self._build_topbar()

        # Main area: left nav | right content
        main_area = tk.Frame(self, bg=BG)
        main_area.pack(fill="both", expand=True)

        self._nav_frame = self._build_nav(main_area)
        self._nav_frame.pack(side="left", fill="y")

        self._content_area = tk.Frame(main_area, bg=BG)
        self._content_area.pack(side="left", fill="both", expand=True)

        # Bottom status bar
        self._status_var = tk.StringVar(value="Ready — insert a USB drive to begin scanning.")
        self._build_statusbar()

        # Navigate to the requested opening screen
        self.show_screen(open_to)

        # If we were launched with results data, inject them
        if self._pending_results:
            self.after(200, self._inject_results)

    # ── Top bar ──────────────────────────────────────────────────────────────

    def _build_topbar(self) -> None:
        """Create the thin top application bar with the app name."""
        bar = tk.Frame(self, bg=PRIMARY, height=44)
        bar.pack(fill="x")
        bar.pack_propagate(False)  # keep fixed height

        tk.Label(
            bar, text="🛡  USB Malware Scanner [0116]",
            bg=PRIMARY, fg=FG, font=FONT_H3,
        ).pack(side="left", padx=16, pady=8)

        tk.Label(
            bar, text="Kali Linux | ClamAV Engine",
            bg=PRIMARY, fg=FG2, font=FONT_SMALL,
        ).pack(side="right", padx=16)

    # ── Navigation panel ─────────────────────────────────────────────────────

    def _build_nav(self, parent: tk.Widget) -> tk.Frame:
        """
        Build the left-side navigation panel with one button per screen.

        Args:
            parent: The frame that contains the nav panel.

        Returns:
            The nav panel Frame.
        """
        nav = tk.Frame(parent, bg=PRIMARY, width=190)
        nav.pack_propagate(False)  # keep fixed width

        tk.Label(nav, text="NAVIGATION", bg=PRIMARY, fg=FG2,
                 font=FONT_SMALL).pack(pady=(16, 8), padx=12, anchor="w")

        self._nav_buttons: dict[str, tk.Button] = {}

        for label, screen_id in self._NAV_ITEMS:
            btn = tk.Button(
                nav,
                text=label,
                bg=PRIMARY, fg=FG2,
                font=FONT_BODY,
                relief="flat",
                anchor="w",
                padx=14, pady=9,
                cursor="hand2",
                command=lambda sid=screen_id: self.show_screen(sid),
            )
            btn.pack(fill="x", padx=4, pady=2)
            add_hover_effect(btn, "#283593", PRIMARY)
            self._nav_buttons[screen_id] = btn

        # Separator
        tk.Frame(nav, bg="#546E7A", height=1).pack(fill="x", padx=8, pady=12)

        # Quick-access scan button at bottom of nav
        scan_quick = tk.Button(
            nav,
            text="🔍  Quick Scan",
            bg=ACCENT, fg="#000000",
            font=FONT_BODY,
            relief="flat",
            padx=14, pady=9,
            cursor="hand2",
            command=self._trigger_manual_scan,
        )
        scan_quick.pack(fill="x", padx=4, pady=2)
        add_hover_effect(scan_quick, "#00B8D4", ACCENT)

        return nav

    # ── Status bar ───────────────────────────────────────────────────────────

    def _build_statusbar(self) -> None:
        """Create the persistent status bar at the bottom of the window."""
        bar = tk.Frame(self, bg="#1C2C33", height=26)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        tk.Label(
            bar,
            textvariable=self._status_var,
            bg="#1C2C33", fg=FG2, font=FONT_SMALL,
        ).pack(side="left", padx=12)

        # Right-side hint
        tk.Label(
            bar, text="USB Malware Scanner [0116]",
            bg="#1C2C33", fg="#546E7A", font=FONT_SMALL,
        ).pack(side="right", padx=12)

    # ── Screen switching ─────────────────────────────────────────────────────

    def show_screen(self, screen_id: str, **kwargs) -> None:
        """
        Switch the content area to the named screen.

        Screens are created lazily on first visit, then cached.  Each screen
        is a Frame that fills the content area.

        Args:
            screen_id: One of 'home', 'scan', 'results', 'quarantine', 'history'.
            **kwargs:  Extra arguments forwarded to the screen constructor.
        """
        # Highlight the active nav button
        for sid, btn in self._nav_buttons.items():
            btn.configure(bg="#283593" if sid == screen_id else PRIMARY)

        # Hide currently visible screen
        if self._current_screen and self._current_screen in self._screen_frames:
            self._screen_frames[self._current_screen].pack_forget()

        self._current_screen = screen_id

        # Destroy cached scan/results screens so they are rebuilt fresh each time
        if screen_id in ("scan", "results") and screen_id in self._screen_frames:
            self._screen_frames.pop(screen_id).destroy()

        if screen_id not in self._screen_frames:
            frame = self._build_screen(screen_id, **kwargs)
            self._screen_frames[screen_id] = frame

        self._screen_frames[screen_id].pack(fill="both", expand=True)

    def _build_screen(self, screen_id: str, **kwargs) -> tk.Frame:
        """
        Construct and return a fresh screen Frame for the given screen_id.

        Args:
            screen_id: The screen identifier string.
            **kwargs:  Additional construction arguments.

        Returns:
            A tk.Frame (or subclass) ready to be packed into the content area.
        """
        s = self._settings

        if screen_id == "home":
            last = self._get_last_scan_summary()
            return HomeScreen(
                self._content_area,
                on_scan_now=self._trigger_manual_scan,
                last_scan_info=last,
            )

        elif screen_id == "scan":
            mount = kwargs.get("mount_point", "")
            return ScanScreen(
                self._content_area,
                on_cancel=self._cancel_scan,
                mount_point=mount,
            )

        elif screen_id == "results":
            scan_result = kwargs.get("scan_result")

            # Nav button clicked before any scan has run — show a placeholder.
            if scan_result is None:
                frame = tk.Frame(self._content_area, bg=BG)
                tk.Label(
                    frame,
                    text="No scan results yet.\n\nInsert a USB drive and run a scan first,\nor wait for the automatic scan to complete.",
                    bg=BG, fg=FG2, font=FONT_H2, justify="center",
                ).pack(expand=True)
                return frame

            hits     = kwargs.get("heuristic_hits", [])
            rp       = kwargs.get("report_path", "")
            vendor   = kwargs.get("device_vendor", "Unknown")
            name     = kwargs.get("device_name", "Unknown")
            did      = kwargs.get("device_id", "")
            actions  = kwargs.get("actions_taken", [])
            severity = kwargs.get("overall_severity", "NONE")
            mp       = kwargs.get("mount_point", "")
            dn       = kwargs.get("device_node", "")
            return ResultsScreen(
                self._content_area,
                scan_result=scan_result,
                heuristic_hits=hits,
                report_path=rp,
                device_vendor=vendor,
                device_name=name,
                device_id=did,
                actions_taken=actions,
                overall_severity=severity,
                mount_point=mp,
                device_node=dn,
                on_quarantine_click=lambda: self.show_screen("quarantine"),
            )

        elif screen_id == "quarantine":
            return QuarantineScreen(
                self._content_area,
                quarantine_dir=s["quarantine_dir"],
            )

        elif screen_id == "history":
            return HistoryScreen(
                self._content_area,
                db_path=s["db_path"],
            )

        else:
            frame = tk.Frame(self._content_area, bg=BG)
            tk.Label(frame, text=f"Unknown screen: {screen_id}",
                     bg=BG, fg=DANGER).pack(expand=True)
            return frame

    # ── Manual scan trigger ──────────────────────────────────────────────────

    def _trigger_manual_scan(self) -> None:
        """
        Attempt to find the currently mounted USB device and start a scan.

        If no USB is mounted, show an informational message.
        """
        mount_point = self._find_mounted_usb()
        if not mount_point:
            messagebox.showinfo(
                "No USB Detected",
                "No USB storage device is currently mounted.\n\n"
                "Please insert a USB drive and try again.",
            )
            return

        # Show the progress screen
        self.show_screen("scan", mount_point=mount_point)

        # Launch scan in a background thread to keep the GUI responsive
        scan_thread = threading.Thread(
            target=self._run_scan,
            args=(mount_point, "manual", "Unknown", "Unknown"),
            daemon=True,
        )
        scan_thread.start()

    def _find_mounted_usb(self) -> str:
        """
        Heuristic search for a mounted USB drive path.

        Looks for mount points under /media/ or /run/media/ that are not
        the system drive.  Returns the first match found, or empty string.

        Returns:
            Mount point string, or '' if none found.
        """
        # Common mount root directories on Debian/Kali Linux
        for base in ("/media", "/run/media"):
            if not os.path.isdir(base):
                continue
            # /media/<user>/<label>  or /run/media/<user>/<label>
            for entry in os.scandir(base):
                if entry.is_dir():
                    # Could be /media/<label> or /media/<user>/
                    if os.path.ismount(entry.path):
                        return entry.path
                    # Nested: /media/<user>/<label>
                    try:
                        for sub in os.scandir(entry.path):
                            if sub.is_dir() and os.path.ismount(sub.path):
                                return sub.path
                    except PermissionError:
                        pass
        return ""

    # ── Scan execution ───────────────────────────────────────────────────────

    def _run_scan(
        self,
        mount_point: str,
        device_node: str,
        device_vendor: str,
        device_name: str,
    ) -> None:
        """
        Execute the full scan pipeline in a worker thread.

        Pipeline:
          1. ClamAV scan (scanner.py)
          2. Heuristic analysis (heuristic.py)
          3. Quarantine threats (quarantine.py)
          4. Save report (reporter.py)
          5. Record in database (database.py)
          6. Switch GUI to Results screen

        Args:
            mount_point:   Mounted USB directory path.
            device_node:   Block device path (e.g. '/dev/sdb1').
            device_vendor: USB vendor name.
            device_name:   USB product name.
        """
        s = self._settings
        self.after(0, lambda: self._status_var.set(f"Scanning {mount_point}…"))

        try:
            # Create a Scanner instance and store it so _cancel_scan() can reach it
            self._active_scan = scanner_mod.Scanner(
                socket_path=s["clamdscan_socket"],
                timeout_seconds=s["scan_timeout_seconds"],
                fallback_enabled=s["clamd_fallback"],
            )

            # Progress callback: dispatch to scan screen on the main thread
            def progress_cb(current_file: str, elapsed: float) -> None:
                if "scan" in self._screen_frames:
                    scan_scr = self._screen_frames["scan"]
                    self.after(0, scan_scr.update_progress, current_file, elapsed)

            scan_result = self._active_scan.scan(
                mount_point=mount_point,
                device_node=device_node,
                progress_callback=progress_cb,
            )

            # Heuristic analysis + full file list
            hits = heuristic.analyse_directory(mount_point)
            all_files = heuristic.list_all_files(mount_point)

            # Ensure quarantine directory exists before attempting quarantine
            quarantine_mod.ensure_quarantine_dir(s["quarantine_dir"])

            # Quarantine all ClamAV-detected threats
            for threat in scan_result.threats:
                sha = quarantine_mod.quarantine_file(
                    file_path=threat.path,
                    threat_name=threat.threat_name,
                    source_device=device_node,
                    quarantine_dir=s["quarantine_dir"],
                )
                threat.action = "quarantined" if sha else "error — quarantine failed"

            # Quarantine heuristic hits as well (tagged Suspicious)
            for hit in hits:
                sha = quarantine_mod.quarantine_file(
                    file_path=hit.path,
                    threat_name=f"Suspicious: {hit.reason}",
                    source_device=device_node,
                    quarantine_dir=s["quarantine_dir"],
                )
                hit.action = "quarantined" if sha else "skipped"

            # Auto-save text report with complete file listing
            report_path = reporter.save_txt_report(
                scan_result=scan_result,
                heuristic_hits=hits,
                device_vendor=device_vendor,
                device_name=device_name,
                report_dir=s["report_dir"],
                all_files=all_files,
            )

            # Persist scan record to SQLite
            from datetime import datetime, timezone
            database.record_scan(
                scan_date=datetime.now(timezone.utc).isoformat(),
                device_node=device_node,
                device_vendor=device_vendor,
                device_product=device_name,
                mount_point=mount_point,
                files_scanned=scan_result.files_scanned,
                infected_count=len(scan_result.threats),
                suspicious_count=len(hits),
                duration_sec=scan_result.duration,
                timed_out=scan_result.timed_out,
                report_path=report_path,
                db_path=s["db_path"],
            )

            # Compute overall severity for the manual scan result
            _order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            all_sev = (
                [getattr(t, "severity", "CRITICAL") for t in scan_result.threats] +
                [getattr(h, "severity", "MEDIUM")   for h in hits]
            )
            overall_severity = next((sv for sv in _order if sv in all_sev), "NONE")

            # Build actions_taken for manual scan
            actions_taken = []
            if hits:
                quarantined = sum(1 for h in hits if h.action == "quarantined")
                if quarantined:
                    actions_taken.append(f"Suspicious files quarantined ({quarantined})")
            if scan_result.threats:
                actions_taken.append(f"ClamAV threats quarantined ({len(scan_result.threats)})")

            # Update the scan screen to 'finished' state, then switch to results
            def finish_on_main():
                if "scan" in self._screen_frames:
                    self._screen_frames["scan"].scan_finished()
                # Brief pause so the user sees the 'Scan complete' message
                self.after(800, lambda: self.show_screen(
                    "results",
                    scan_result=scan_result,
                    heuristic_hits=hits,
                    report_path=report_path,
                    device_vendor=device_vendor,
                    device_name=device_name,
                    device_id="",
                    actions_taken=actions_taken,
                    overall_severity=overall_severity,
                    mount_point=mount_point,
                    device_node=device_node,
                ))
                total = len(scan_result.threats) + len(hits)
                self._status_var.set(
                    f"Scan complete — {scan_result.files_scanned} files, {total} issue(s)"
                )

            self.after(0, finish_on_main)

        except Exception as exc:
            logger.exception("Scan pipeline error: %s", exc)

            def show_error():
                # Clear the stuck scan screen
                if "scan" in self._screen_frames:
                    self._screen_frames["scan"].pack_forget()
                self._status_var.set(f"Scan failed: {exc}")
                messagebox.showerror(
                    "Scan Failed",
                    f"An unexpected error occurred during scanning:\n\n{exc}\n\n"
                    "Check the log for details.",
                )
                self.show_screen("home")

            self.after(0, show_error)

        finally:
            self._active_scan = None

    def _cancel_scan(self) -> None:
        """Signal the active Scanner to stop."""
        if self._active_scan:
            self._active_scan.cancel()
        self._status_var.set("Scan cancelled by user.")

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _get_last_scan_summary(self) -> dict:
        """
        Fetch the most recent scan record from the database for the Home card.

        Returns:
            Dict with keys 'date', 'device', 'files', 'threats', or empty dict.
        """
        records = database.fetch_all_scans(self._settings["db_path"])
        if not records:
            return {}
        r = records[0]
        return {
            "date":    r.get("scan_date", "")[:19].replace("T", " "),
            "device":  r.get("device_node", "—"),
            "files":   r.get("files_scanned", 0),
            "threats": r.get("infected_count", 0) + r.get("suspicious_count", 0),
        }

    def _inject_results(self) -> None:
        """
        If the app was opened with --results <json>, load and show that data.

        The daemon writes a temp JSON with scan result data when spawning the GUI.
        """
        if not self._pending_results:
            return

        from modules.scanner  import ScanResult, FileThreat
        from modules.heuristic import HeuristicHit

        rd = self._pending_results

        sr = ScanResult(
            mount_point=rd.get("mount_point", ""),
            device_node=rd.get("device_node", ""),
        )
        sr.start_time    = rd.get("start_time", 0.0)
        sr.end_time      = rd.get("end_time", 0.0)
        sr.files_scanned = rd.get("files_scanned", 0)
        sr.timed_out     = rd.get("timed_out", False)
        sr.threats = [
            FileThreat(
                path=t["path"],
                threat_name=t["threat_name"],
                severity=t.get("severity", "CRITICAL"),
                action=t.get("action", "pending"),
            )
            for t in rd.get("threats", [])
        ]

        hits = [
            HeuristicHit(
                path=h["path"],
                reason=h["reason"],
                rule=h["rule"],
                severity=h.get("severity", "MEDIUM"),
                action=h.get("action", "pending"),
            )
            for h in rd.get("heuristic_hits", [])
        ]

        self.show_screen(
            "results",
            scan_result=sr,
            heuristic_hits=hits,
            report_path=rd.get("report_path", ""),
            device_vendor=rd.get("device_vendor", "Unknown"),
            device_name=rd.get("device_name", "Unknown"),
            device_id=rd.get("device_id", ""),
            actions_taken=rd.get("actions_taken", []),
            overall_severity=rd.get("overall_severity", "NONE"),
            mount_point=rd.get("mount_point", ""),
            device_node=rd.get("device_node", ""),
        )


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    """Parse CLI args and launch the Tkinter application."""
    parser = argparse.ArgumentParser(description="USB Malware Scanner [0116] GUI")
    parser.add_argument(
        "--results",
        metavar="JSON_PATH",
        help="Path to a JSON file with scan results (used when spawned by daemon)",
    )
    parser.add_argument(
        "--screen",
        default="home",
        help="Screen to open on startup (home/quarantine/history)",
    )
    args = parser.parse_args()

    settings = _load_settings()

    results_data = None
    if args.results and os.path.exists(args.results):
        try:
            with open(args.results) as f:
                results_data = json.load(f)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not load results JSON: %s", exc)

    open_to = "results" if results_data else args.screen

    app = App(settings=settings, open_to=open_to, results_data=results_data)
    app.mainloop()


if __name__ == "__main__":
    main()
