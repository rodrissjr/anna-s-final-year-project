# USB Malware Scanner [0116]

**Author:** [Your Full Name]  
**Supervisor:** [Supervisor Name]  
**Institution:** [Your University / College]  
**Module:** Final Year Project  
**Academic Year:** 2025–2026

---

## 1. Project Description

USB Malware Scanner [0116] is a desktop security application for Kali Linux that automatically detects when a USB storage device is inserted, performs a rapid malware scan using the ClamAV antivirus engine, and quarantines any threats found. The application combines signature-based detection (ClamAV) with a custom heuristic analysis module to catch suspicious files that virus definitions may not yet cover. A Tkinter graphical interface provides real-time scan progress, color-coded results, a quarantine manager, and a full scan history — while a systemd background daemon ensures the scanner is always active from boot, requiring no manual intervention from the user.

---

## 2. Key Features

- **Automatic USB Detection** — uses the `pyudev` library to listen for udev block-device events in real time
- **ClamAV Integration** — invokes `clamdscan` (daemon-backed, fast) with fallback to `clamscan`
- **≤ 5-Second Scan Guarantee** — the clamd daemon keeps virus signatures resident in RAM
- **Heuristic Analysis** — detects dangerous extensions, hidden files, autorun scripts, and obfuscated double-extensions
- **Secure Quarantine** — moves threats to `/var/quarantine/usb_scanner/`, renamed to their SHA256 hash, permissions `700`
- **Timestamped Reports** — auto-saved `.txt` reports; optional user-chosen save location with `.pdf` support via ReportLab
- **SQLite Scan History** — every scan is logged; browsable in the History screen
- **Dark-Themed Tkinter GUI** — five screens with hover effects, progress bar, and Unicode status icons
- **systemd Auto-Start** — the daemon starts on boot; no manual launch required

---

## 3. System Requirements

| Requirement | Detail |
|---|---|
| Operating System | Kali Linux (rolling release, kernel 5.x or later) |
| Python | 3.10 or later |
| Antivirus Engine | ClamAV 0.103+ with `clamav-daemon` |
| Internet (first run) | Required for `freshclam` virus definition download |
| Privileges | `install.sh` and `daemon.py` require `root`; GUI runs as the logged-in user |
| Display | X11 session (the daemon spawns the GUI via `DISPLAY=:0`) |

---

## 4. Architecture Diagram

```
  ┌─────────────────────────────────────────────────────────────────┐
  │                        SYSTEM BOOT                              │
  │                            │                                    │
  │              systemd  usb-scanner.service                       │
  │                            │                                    │
  │                     ┌──────▼───────┐                            │
  │                     │  daemon.py   │  (runs as root)            │
  │                     │  [main loop] │                            │
  │                     └──────┬───────┘                            │
  │                            │ imports                            │
  │              ┌─────────────▼──────────────┐                     │
  │              │     usb_monitor.py          │                     │
  │              │  pyudev Context + Monitor   │                     │
  │              │  polls /proc/mounts         │                     │
  │              └─────────────┬──────────────┘                     │
  │                  USB event │ (mount point resolved)              │
  │              ┌─────────────▼──────────────┐                     │
  │              │       scanner.py            │                     │
  │              │  clamdscan subprocess       │                     │
  │              │  5-second soft timeout      │                     │
  │              └──────┬──────────┬───────────┘                    │
  │                     │          │                                 │
  │        ┌────────────▼─┐  ┌─────▼──────────┐                    │
  │        │ heuristic.py │  │ quarantine.py   │                    │
  │        │ ext/pattern  │  │ SHA256 rename   │                    │
  │        │ checks       │  │ /var/quarantine │                    │
  │        └────────────┬─┘  └─────┬───────────┘                   │
  │                     │          │                                 │
  │              ┌───────▼──────────▼──────┐                        │
  │              │      reporter.py         │                        │
  │              │  .txt / .pdf generation  │                        │
  │              │      database.py         │                        │
  │              │  SQLite scan history     │                        │
  │              └──────────┬───────────────┘                       │
  │                         │ spawns (threats found OR manual)       │
  │              ┌──────────▼───────────────┐                       │
  │              │        main.py           │                        │
  │              │   Tkinter GUI (5 screens) │                       │
  │              │  Home│Progress│Results    │                       │
  │              │  Quarantine│History       │                       │
  │              └──────────────────────────┘                       │
  └─────────────────────────────────────────────────────────────────┘
```

**Explanation:** `daemon.py` is the always-on background process started by systemd at boot. It instantiates `usb_monitor.py` which blocks on udev events. When a USB storage device is inserted, the monitor resolves the mount point and hands it to `scanner.py`. The scanner runs ClamAV in a subprocess and passes results to `heuristic.py` and `quarantine.py`. `reporter.py` and `database.py` persist the results. If threats are found the daemon spawns `main.py` — the Tkinter GUI — in the user's X11 session to display results and allow interaction.

---

## 5. Step-by-Step Installation on Kali Linux

### Prerequisites
Ensure you have a working internet connection for the first run (virus definition download).

### Step 1 — Update the system
```bash
sudo apt update && sudo apt upgrade -y
```

### Step 2 — Install ClamAV and dependencies
```bash
sudo apt install -y clamav clamav-daemon python3-tk python3-pip libnotify-bin
```

### Step 3 — Update virus definitions
```bash
sudo systemctl stop clamav-freshclam
sudo freshclam
sudo systemctl start clamav-freshclam
```

### Step 4 — Enable the ClamAV daemon
```bash
sudo systemctl enable --now clamav-daemon
```
Verify it is running:
```bash
sudo systemctl status clamav-daemon
```

### Step 5 — Extract the project archive
```bash
unzip usb_malware_scanner.zip -d ~/
```

### Step 6 — Enter the project folder
```bash
cd ~/usb_malware_scanner
```

### Step 7 — Make the installer executable
```bash
chmod +x install.sh
```

### Step 8 — Run the installer (as root)
```bash
sudo ./install.sh
```
The installer will: install Python packages, copy the project to `/opt/usb_malware_scanner/`, create the quarantine directory, and install + enable the systemd service.

### Step 9 — Verify the service
```bash
sudo systemctl status usb-scanner.service
```
You should see `active (running)`.

### Step 10 — Reboot (recommended)
```bash
sudo reboot
```
After reboot the daemon starts automatically and the scanner is live.

---

## 6. First Run / Testing

To safely verify that ClamAV detection works, use the **EICAR test file** — a harmless string that every compliant antivirus must detect:

```bash
# Mount a USB drive first, then:
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
  > /media/$(whoami)/YOUR_USB_LABEL/eicar.txt
```

Insert the USB (or if already inserted, use the **Scan Now** button on the Home screen). The scanner should:
1. Detect the EICAR file as `Eicar-Signature`
2. Move it to `/var/quarantine/usb_scanner/`
3. Display a red "Infected" entry in the Results screen
4. Save a report to `~/.usb_scanner/reports/`

**Never test with real malware samples.** The EICAR string is the accepted academic testing standard.

---

## 7. Usage Guide

### Home Screen
The first screen shown on launch. Displays the application title banner, a color-coded service status dot (green = daemon running, red = stopped), a **Scan Now** button to manually trigger a scan of any already-mounted USB, and a summary card showing the most recent scan result.

### Scan Progress Screen
Shown automatically when a scan starts. Contains a real-time progress bar (cyan accent), a label showing the currently scanned file path, a files-per-second counter, elapsed time, and a **Cancel** button that sends a stop signal to the scanning thread.

### Scan Results Screen
Shown after a scan completes. Displays a color-coded table:
- **Green** rows = clean files (not shown individually; only count shown)
- **Amber** rows = suspicious files flagged by heuristic analysis
- **Red** rows = infected files detected by ClamAV

Columns: File Name | Full Path | Threat / Reason | Action Taken.  
The **Save Report** button opens a file dialog to save a `.txt` or `.pdf` copy.

### Quarantine Manager Screen
Lists all currently quarantined files in a table: SHA256 Filename | Original Name | Date | Threat Name | Source Device.  
- **Restore** — moves the file back to its original location (requires confirmation)
- **Delete Permanently** — irreversibly removes the file (requires double confirmation)

### Scan History Screen
Shows every past scan logged in the SQLite database. Columns: Date | Device | Files Scanned | Threats Found.  
Double-click any row to open the full saved report in a scrollable text viewer.

---

## 8. Configuration

The file `config/settings.json` holds all tunable parameters:

| Key | Default | Description |
|---|---|---|
| `quarantine_dir` | `/var/quarantine/usb_scanner` | Where threats are moved |
| `report_dir` | `~/.usb_scanner/reports` | Auto-save directory for reports |
| `log_file` | `/var/log/usb_scanner.log` | Log output path |
| `scan_timeout_seconds` | `5` | Soft timeout for ClamAV scan |
| `dangerous_extensions` | `[".exe",".bat",...]` | Extensions flagged by heuristic |
| `clamdscan_socket` | `/var/run/clamav/clamd.ctl` | Unix socket for clamd daemon |
| `db_path` | `~/.usb_scanner/history.db` | SQLite database location |

Edit this file before running the installer, or edit `/opt/usb_malware_scanner/config/settings.json` after installation and restart the service.

---

## 9. Troubleshooting

### 1. `clamdscan: Can't connect to clamd`
The ClamAV daemon is not running. Fix:
```bash
sudo systemctl start clamav-daemon
sudo systemctl status clamav-daemon   # check for errors
sudo journalctl -u clamav-daemon -n 50
```

### 2. USB drive is not detected / no scan starts
Check that `pyudev` is installed and the udev service is active:
```bash
pip3 show pyudev
sudo systemctl status systemd-udevd
```
Also verify the drive appears in `lsblk` and that it gets a mount point in `/proc/mounts` within a few seconds of insertion.

### 3. `Permission denied` on the quarantine directory
The quarantine directory is intentionally only accessible by root. The daemon runs as root and should never encounter this. If you see this error in the log, verify the service is running as root:
```bash
sudo systemctl cat usb-scanner.service   # should show User=root
```

### 4. GUI does not appear after a threat is found
The daemon spawns the GUI using `DISPLAY=:0`. If you are on a different display (e.g., `:1`) or using Wayland, the spawn will fail silently. Check `/var/log/usb_scanner.log` for the exact spawn command, then test it manually:
```bash
sudo -u $USER DISPLAY=:0 python3 /opt/usb_malware_scanner/main.py
```
For Wayland sessions set `WAYLAND_DISPLAY=wayland-0` in the service environment instead.

### 5. `freshclam` fails / database not up to date
`freshclam` requires internet access and a working DNS. If it fails:
```bash
sudo systemctl stop clamav-freshclam
sudo freshclam --verbose
```
If behind a proxy, set `HTTPProxyServer` in `/etc/clamav/freshclam.conf`.

---

## 10. Uninstallation

```bash
cd ~/usb_malware_scanner
chmod +x uninstall.sh
sudo ./uninstall.sh
```

This will stop and disable the service, remove `/opt/usb_malware_scanner/`, remove the systemd unit, and optionally remove the quarantine directory (you will be prompted — quarantined threats will be permanently deleted if you confirm).

---

## 11. Design Justification

**ClamAV** was selected because it is the leading open-source antivirus engine with an active signature database (updated multiple times daily via `freshclam`), has a well-documented command-line interface suitable for subprocess integration, and its daemon (`clamd`) keeps signatures in RAM enabling sub-second scan initiation — critical for the ≤ 5-second requirement.

**Tkinter** was chosen as the GUI framework because it ships with Python's standard library on all Linux distributions (no extra installation risk), is fully supported on Kali Linux's X11 stack, and is sufficient for the five-screen interface required. The ttk widget set provides native-looking progress bars and treeviews.

**pyudev** is the Python binding for Linux's udev subsystem — the correct, event-driven way to detect hardware insertions on Linux. Polling `/dev` or `/sys` would be unreliable; pyudev uses netlink sockets internally so events arrive with zero CPU busy-wait.

**SHA256** renaming of quarantined files eliminates accidental execution risk (the file loses its extension and original name) while providing a collision-resistant, deterministic identifier. The `quarantine_index.json` links the hash back to metadata, enabling restore without storing the original name in the filename itself.

**systemd** is the standard init and service manager on all modern Debian/Kali systems. Writing a `.service` unit provides: automatic restart on crash, dependency ordering (starts after `network.target`), journal logging, and a single `systemctl` command for management — far superior to cron or rc.local for a persistent daemon.

**SQLite** (via Python's built-in `sqlite3` module) provides persistent, queryable scan history with zero external dependencies. For the read/write load of this application (at most a few writes per day) SQLite's file-based model is perfectly adequate and avoids the complexity of a client–server database.

---

## 12. Project Scope and Limitations

**In scope:**
- Automatic USB storage device detection on Kali Linux
- ClamAV signature-based scanning with clamd fallback
- Custom heuristic analysis (extensions, hidden files, autorun, double-extensions)
- Secure quarantine with SHA256 renaming
- Tkinter desktop GUI with five screens
- SQLite scan history
- .txt and .pdf report generation
- systemd auto-start daemon

**Out of scope (not implemented):**
- Cloud / online scanning (no VirusTotal or external API)
- Machine learning or AI-based detection
- Mobile, web, or cross-platform versions
- Browser extensions
- Real-time on-access monitoring beyond USB events
- Network traffic or email scanning
- Windows or macOS support

**Known limitations:**
- Scan speed is bounded by ClamAV signature database size (~400 MB); very large individual files may exceed the 5-second soft timeout
- The GUI must be launched in an X11 session; Wayland requires additional configuration
- Root privilege is required for the daemon; the design assumes a single-user workstation

---

## 13. License

```
MIT License (Academic Use)

Copyright (c) 2026 [Your Full Name]

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files, to deal in the Software
without restriction, including without limitation the rights to use, copy,
modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
```
