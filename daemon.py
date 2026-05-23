"""
daemon.py — Background USB monitor daemon.

Run as root by systemd (usb-scanner.service).  This process:
  1. Writes its PID to /var/run/usb_scanner.pid so the GUI can check
     whether the daemon is running.
  2. Starts the USBMonitor which blocks on udev netlink events.
  3. On USB insertion: sends a desktop notification, runs the full scan
     pipeline, and (if threats are found) spawns main.py in the user's
     X11 session.
  4. Handles SIGTERM/SIGINT cleanly.

The daemon must stay running at all times — systemd is configured with
Restart=always to restart it if it crashes.
"""

import json
import logging
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from typing import Optional

# Ensure project root is importable
PROJECT_ROOT = os.path.dirname(os.path.realpath(__file__))
for _p in (PROJECT_ROOT, os.path.dirname(PROJECT_ROOT)):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)

# Use the venv Python when spawning GUI scripts so pip packages are available.
# Falls back to bare 'python3' if the venv hasn't been created yet (dev mode).
_VENV_PYTHON = os.path.join(PROJECT_ROOT, "venv", "bin", "python3")
_PYTHON = _VENV_PYTHON if os.path.exists(_VENV_PYTHON) else "python3"

import modules.database   as database
import modules.heuristic  as heuristic
import modules.quarantine as quarantine_mod
import modules.reporter   as reporter
import modules.scanner    as scanner_mod
from modules.usb_monitor import USBMonitor

# ── Logging (daemon writes to /var/log/usb_scanner.log) ─────────────────────
LOG_FILE = "/var/log/usb_scanner.log"
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, mode="a"),
        logging.StreamHandler(sys.stdout),  # journald captures stdout
    ],
)
logger = logging.getLogger("daemon")

PID_FILE = "/var/run/usb_scanner.pid"

# ── Settings ──────────────────────────────────────────────────────────────────
_SETTINGS_PATH = os.path.join(PROJECT_ROOT, "config", "settings.json")


def _load_settings() -> dict:
    """Load settings.json, returning defaults if the file is missing/invalid."""
    defaults = {
        "quarantine_dir": "/var/quarantine/usb_scanner",
        "report_dir": os.path.expanduser("~/.usb_scanner/reports"),
        "db_path": os.path.expanduser("~/.usb_scanner/history.db"),
        "scan_timeout_seconds": 120,
        "clamdscan_socket": "/var/run/clamav/clamd.ctl",
        "clamd_fallback": True,
        "notify_send_enabled": True,
    }
    try:
        with open(_SETTINGS_PATH) as f:
            cfg = json.load(f)
        for key in ("quarantine_dir", "report_dir", "db_path"):
            if key in cfg:
                cfg[key] = os.path.expanduser(cfg[key])
        return {**defaults, **cfg}
    except Exception as exc:  # noqa: BLE001
        logger.warning("Cannot load settings.json (%s); using defaults", exc)
        return defaults


# ── Desktop notification ──────────────────────────────────────────────────────

def _notify(title: str, body: str, urgency: str = "normal") -> None:
    """
    Send a desktop notification via notify-send, running as the logged-in user.

    The daemon runs as root, which has no display session.  We use
    'sudo -u <user> env ...' to drop to the desktop user so libnotify
    can reach the correct D-Bus notification daemon.

    Args:
        title:   Notification heading.
        body:    Notification body text.
        urgency: 'low', 'normal', or 'critical'.
    """
    try:
        user = _get_active_user()
        if not user:
            logger.warning("notify-send skipped: could not determine active user")
            return

        uid = _get_uid(user)
        cmd = [
            "sudo", "-u", user, "env",
            "DISPLAY=:0",
            f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus",
            f"HOME=/home/{user}",
            "notify-send",
            "--urgency", urgency,
            "--app-name", "USB Scanner",
            "--expire-time", "15000",  # keep visible for 15 s
            title, body,
        ]
        subprocess.run(cmd, timeout=10, capture_output=True)
    except Exception as exc:  # noqa: BLE001
        logger.warning("notify-send failed: %s", exc)


def _get_active_user() -> Optional[str]:
    """
    Return the username of the currently logged-in desktop user.

    Tries three methods in order:
    1. loginctl — most reliable on systemd systems; looks for x11/wayland session.
    2. who — parses X session entries (username ... (:N) format).
    3. /run/user/ scan — finds the first non-root UID runtime directory.

    Returns:
        Username string, or None if not determinable.
    """
    # 1. loginctl (preferred on systemd/Parrot/Kali)
    try:
        sessions = subprocess.run(
            ["loginctl", "list-sessions", "--no-legend"],
            capture_output=True, text=True, timeout=5,
        )
        for line in sessions.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            session_id = parts[0]
            detail = subprocess.run(
                ["loginctl", "show-session", session_id,
                 "--property=Type,Name,State"],
                capture_output=True, text=True, timeout=5,
            )
            info: dict = {}
            for prop in detail.stdout.splitlines():
                if "=" in prop:
                    k, v = prop.split("=", 1)
                    info[k] = v
            if info.get("Type") in ("x11", "wayland", "mir") and info.get("State") == "active":
                user = info.get("Name", "")
                if user and user != "root":
                    return user
    except Exception:  # noqa: BLE001
        pass

    # 2. who — parses lines like: liberatus :0 2024-01-01 09:00 (:0)
    try:
        result = subprocess.run(["who"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[4].startswith("(:"):
                if parts[0] != "root":
                    return parts[0]
        # Fallback: first non-root user in who output
        for line in result.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] != "root":
                return parts[0]
    except Exception:  # noqa: BLE001
        pass

    # 3. Scan /run/user/ for a non-root runtime directory
    try:
        import pwd
        for entry in os.scandir("/run/user"):
            if entry.is_dir() and entry.name.isdigit():
                uid = int(entry.name)
                if uid >= 1000:  # real user UIDs start at 1000
                    try:
                        return pwd.getpwuid(uid).pw_name
                    except KeyError:
                        pass
    except Exception:  # noqa: BLE001
        pass

    return None


def _get_uid(username: str) -> int:
    """
    Return the numeric UID for a username.

    Args:
        username: The login name.

    Returns:
        Integer UID, or 1000 as a fallback.
    """
    try:
        import pwd
        return pwd.getpwnam(username).pw_uid
    except Exception:  # noqa: BLE001
        return 1000


# ── GUI spawn ─────────────────────────────────────────────────────────────────

def _spawn_as_user(script: str, *args: str) -> None:
    """
    Run a Python script as the logged-in desktop user with correct display env.

    Args:
        script: Absolute path to the Python script to execute.
        *args:  Additional command-line arguments forwarded to the script.
    """
    user = _get_active_user()
    if not user:
        logger.error("Cannot determine logged-in user; %s will not be spawned", script)
        return

    uid = _get_uid(user)
    try:
        subprocess.Popen(
            [
                "sudo", "-u", user, "env",
                "DISPLAY=:0",
                f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus",
                f"HOME=/home/{user}",
                f"PYTHONPATH={PROJECT_ROOT}",
                _PYTHON, script,
                *args,
            ],
        )
        logger.info("Spawned %s as user %s", os.path.basename(script), user)
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to spawn %s: %s", script, exc)


def _spawn_popup(results_json_path: str) -> None:
    """Launch the professional popup notification window as the desktop user."""
    popup_script = os.path.join(PROJECT_ROOT, "popup.py")
    _spawn_as_user(popup_script, results_json_path)


def _spawn_gui(results_json_path: str) -> None:
    """Launch the full report GUI (main.py) as the desktop user."""
    gui_script = os.path.join(PROJECT_ROOT, "main.py")
    _spawn_as_user(gui_script, "--results", results_json_path)


def _unmount_device(mount_point: str) -> bool:
    """
    Lazily unmount a USB device to block user access after threat detection.

    Uses 'umount --lazy' so the mount is detached even if files are open;
    new access attempts will fail immediately.

    Args:
        mount_point: The filesystem path where the device is mounted.

    Returns:
        True if umount succeeded, False otherwise.
    """
    try:
        result = subprocess.run(
            ["umount", "--lazy", mount_point],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            logger.info("Unmounted %s after threat detection", mount_point)
            return True
        logger.error("umount failed for %s: %s", mount_point, result.stderr.strip())
        return False
    except Exception as exc:  # noqa: BLE001
        logger.error("Could not unmount %s: %s", mount_point, exc)
        return False


# ── Core scan pipeline ────────────────────────────────────────────────────────

def _get_device_info(device_node: str) -> tuple[str, str, str]:
    """
    Retrieve USB vendor, product name, and VID/PID identifier via udevadm.

    Args:
        device_node: Block device path e.g. '/dev/sdb1'.

    Returns:
        Tuple (vendor, product, device_id) — all default to 'Unknown'/'' on failure.
        device_id is formatted as 'USB\\VID_XXXX&PID_YYYY'.
    """
    vendor, product, device_id = "Unknown", "Unknown", ""
    try:
        result = subprocess.run(
            ["udevadm", "info", "--query=property", "--name", device_node],
            capture_output=True, text=True, timeout=5,
        )
        vid, pid = "", ""
        for line in result.stdout.splitlines():
            if line.startswith("ID_VENDOR="):
                vendor = line.split("=", 1)[1]
            elif line.startswith("ID_MODEL="):
                product = line.split("=", 1)[1]
            elif line.startswith("ID_VENDOR_ID="):
                vid = line.split("=", 1)[1].strip()
            elif line.startswith("ID_MODEL_ID="):
                pid = line.split("=", 1)[1].strip()
        if vid and pid:
            device_id = f"USB\\VID_{vid.upper()}&PID_{pid.upper()}"
    except Exception as exc:  # noqa: BLE001
        logger.warning("udevadm info failed for %s: %s", device_node, exc)
    return vendor, product, device_id


def on_usb_inserted(device_node: str, mount_point: str) -> None:
    """
    Callback invoked by USBMonitor when a USB device is inserted and mounted.

    This function runs in the USBMonitor background thread.

    Args:
        device_node:  Block device path, e.g. '/dev/sdb1'.
        mount_point:  Resolved mount directory, e.g. '/media/user/USBDRIVE'.
    """
    settings = _load_settings()

    logger.info("USB inserted: %s at %s", device_node, mount_point)

    # Immediate "please wait" notification — before the scan starts
    _notify(
        "USB Drive Detected — Please Wait",
        f"Scanning {mount_point} for malware.\nDo not remove the drive until scanning is complete.",
        urgency="normal",
    )

    device_vendor, device_name, device_id = _get_device_info(device_node)

    # ── Step 1: ClamAV scan ──────────────────────────────────────────────────
    scan = scanner_mod.Scanner(
        socket_path=settings["clamdscan_socket"],
        timeout_seconds=settings["scan_timeout_seconds"],
        fallback_enabled=settings["clamd_fallback"],
    )
    scan_result = scan.scan(mount_point=mount_point, device_node=device_node)

    # ── Step 2: Heuristic analysis + full file list ──────────────────────────
    hits = heuristic.analyse_directory(mount_point)
    all_files = heuristic.list_all_files(mount_point)

    # ── Step 3: Quarantine threats ───────────────────────────────────────────
    quarantine_mod.ensure_quarantine_dir(settings["quarantine_dir"])

    for threat in scan_result.threats:
        sha = quarantine_mod.quarantine_file(
            file_path=threat.path,
            threat_name=threat.threat_name,
            source_device=device_node,
            quarantine_dir=settings["quarantine_dir"],
        )
        threat.action = "quarantined" if sha else "error"

    for hit in hits:
        sha = quarantine_mod.quarantine_file(
            file_path=hit.path,
            threat_name=f"Suspicious: {hit.reason}",
            source_device=device_node,
            quarantine_dir=settings["quarantine_dir"],
        )
        hit.action = "quarantined" if sha else "skipped"

    # ── Step 4: Save report ──────────────────────────────────────────────────
    report_path = reporter.save_txt_report(
        scan_result=scan_result,
        heuristic_hits=hits,
        device_vendor=device_vendor,
        device_name=device_name,
        report_dir=settings["report_dir"],
        all_files=all_files,
    )

    # ── Step 5: Record in database ───────────────────────────────────────────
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
        db_path=settings["db_path"],
    )

    total_threats = len(scan_result.threats) + len(hits)

    # ── Step 6: Build actions_taken list ─────────────────────────────────────
    actions_taken: list[str] = []

    has_autorun = any(h.rule == "autorun_inf" for h in hits)
    if has_autorun:
        actions_taken.append("AutoRun script disabled")

    if total_threats > 0:
        # Block USB access immediately by unmounting the drive
        blocked = _unmount_device(mount_point)
        if blocked:
            actions_taken.append("USB access blocked — drive unmounted")

        if scan_result.threats:
            actions_taken.append(
                f"ClamAV threats quarantined ({len(scan_result.threats)} file(s))"
            )
        if hits:
            quarantined_hits = sum(1 for h in hits if h.action == "quarantined")
            if quarantined_hits:
                actions_taken.append(
                    f"Suspicious files quarantined ({quarantined_hits} file(s))"
                )

    # Compute overall severity (highest across all findings)
    _order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    all_severities = (
        [t.severity for t in scan_result.threats] +
        [h.severity for h in hits]
    )
    overall_severity = next(
        (s for s in _order if s in all_severities), "NONE"
    )

    # ── Step 7: Build results JSON and spawn popup for BOTH clean and infected ─
    results_data = {
        "mount_point":       mount_point,
        "device_node":       device_node,
        "device_vendor":     device_vendor,
        "device_name":       device_name,
        "device_id":         device_id,
        "start_time":        scan_result.start_time,
        "end_time":          scan_result.end_time,
        "files_scanned":     scan_result.files_scanned,
        "timed_out":         scan_result.timed_out,
        "report_path":       report_path,
        "status":            "infected" if total_threats > 0 else "clean",
        "overall_severity":  overall_severity,
        "actions_taken":     actions_taken,
        "threats": [
            {
                "path":        t.path,
                "threat_name": t.threat_name,
                "severity":    t.severity,
                "action":      t.action,
            }
            for t in scan_result.threats
        ],
        "heuristic_hits": [
            {
                "path":     h.path,
                "reason":   h.reason,
                "rule":     h.rule,
                "severity": h.severity,
                "action":   h.action,
            }
            for h in hits
        ],
    }

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", prefix="usb_scan_", delete=False
    ) as tmp:
        json.dump(results_data, tmp)
        tmp_path = tmp.name

    # Always spawn the professional popup for both clean and infected results
    _spawn_popup(tmp_path)

    if total_threats > 0:
        logger.info(
            "Infected scan: %d threat(s), severity=%s, USB blocked on %s",
            total_threats, overall_severity, mount_point,
        )
    else:
        logger.info(
            "Clean scan: %d file(s) scanned on %s in %.1fs",
            scan_result.files_scanned, mount_point, scan_result.duration,
        )


# ── PID file management ───────────────────────────────────────────────────────

def _write_pid() -> None:
    """Write the current process PID to PID_FILE."""
    try:
        with open(PID_FILE, "w") as f:
            f.write(str(os.getpid()))
    except OSError as err:
        logger.warning("Could not write PID file: %s", err)


def _remove_pid() -> None:
    """Remove the PID file on clean shutdown."""
    try:
        if os.path.exists(PID_FILE):
            os.remove(PID_FILE)
    except OSError:
        pass


# ── Signal handling ───────────────────────────────────────────────────────────

_monitor: Optional[USBMonitor] = None


def _handle_signal(signum: int, frame) -> None:  # noqa: ANN001
    """
    Handle SIGTERM and SIGINT for clean shutdown.

    Args:
        signum: Signal number received.
        frame:  Current stack frame (unused).
    """
    logger.info("Received signal %d — shutting down daemon", signum)
    if _monitor:
        _monitor.stop()
    _remove_pid()
    sys.exit(0)


# ── Main entry point ──────────────────────────────────────────────────────────

def main() -> None:
    """Start the daemon: initialise resources and block on the USB monitor."""
    logger.info("USB Malware Scanner [0116] daemon starting (PID %d)", os.getpid())

    # Register signal handlers for graceful shutdown
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT,  _handle_signal)

    settings = _load_settings()

    # Ensure required directories exist
    quarantine_mod.ensure_quarantine_dir(settings["quarantine_dir"])
    database.initialise_db(settings["db_path"])

    # Write PID file so the GUI can check daemon status
    _write_pid()

    # Start the USB monitor — runs in a daemon thread
    global _monitor
    _monitor = USBMonitor(on_usb_inserted=on_usb_inserted)
    _monitor.start()

    logger.info("Daemon running — listening for USB events")

    # Keep the main thread alive; the monitor thread does all the work.
    # We wake every 60 seconds just to confirm the daemon is alive in logs.
    try:
        while True:
            time.sleep(60)
            logger.debug("Daemon heartbeat — still running")
    except KeyboardInterrupt:
        _handle_signal(signal.SIGINT, None)


if __name__ == "__main__":
    main()
