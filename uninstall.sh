#!/usr/bin/env bash
# uninstall.sh — Clean removal of USB Malware Scanner [0116]
# Must be run as root: sudo ./uninstall.sh

set -eu

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }

if [ "$(id -u)" -ne 0 ]; then
    echo -e "${RED}[ERROR]${NC} Run as root: sudo ./uninstall.sh"
    exit 1
fi

INSTALL_DIR="/opt/usb_malware_scanner"
QUARANTINE_DIR="/var/quarantine/usb_scanner"
LOG_FILE="/var/log/usb_scanner.log"
SERVICE_FILE="/etc/systemd/system/usb-scanner.service"
PID_FILE="/var/run/usb_scanner.pid"

info "=== USB Malware Scanner [0116] Uninstaller ==="

# ── Stop and disable the systemd service ─────────────────────────────────────
info "Stopping and disabling usb-scanner.service…"
systemctl stop    usb-scanner.service 2>/dev/null || warn "Service was not running."
systemctl disable usb-scanner.service 2>/dev/null || true

# ── Remove service unit file ─────────────────────────────────────────────────
if [ -f "${SERVICE_FILE}" ]; then
    rm -f "${SERVICE_FILE}"
    info "Removed ${SERVICE_FILE}"
fi
systemctl daemon-reload

# ── Remove PID file ───────────────────────────────────────────────────────────
[ -f "${PID_FILE}" ] && rm -f "${PID_FILE}" && info "Removed ${PID_FILE}"

# ── Remove installation directory ────────────────────────────────────────────
if [ -d "${INSTALL_DIR}" ]; then
    rm -rf "${INSTALL_DIR}"
    info "Removed ${INSTALL_DIR}"
else
    warn "${INSTALL_DIR} not found — skipping"
fi

# ── Remove log file ───────────────────────────────────────────────────────────
if [ -f "${LOG_FILE}" ]; then
    rm -f "${LOG_FILE}"
    info "Removed ${LOG_FILE}"
fi

# ── Ask about quarantine directory ────────────────────────────────────────────
if [ -d "${QUARANTINE_DIR}" ]; then
    echo ""
    echo -e "${YELLOW}WARNING:${NC} The quarantine directory still contains files:"
    echo "  ${QUARANTINE_DIR}"
    echo "  These are quarantined threat files. Deleting them is irreversible."
    echo ""
    read -rp "Delete the quarantine directory and ALL its contents? [y/N]: " answer
    if [[ "${answer,,}" == "y" ]]; then
        rm -rf "${QUARANTINE_DIR}"
        info "Quarantine directory removed."
    else
        info "Quarantine directory preserved at ${QUARANTINE_DIR}"
    fi
fi

# ── Ask about user data (~/.usb_scanner) ─────────────────────────────────────
REAL_USER="${SUDO_USER:-$USER}"
USER_HOME=$(getent passwd "${REAL_USER}" | cut -d: -f6)
USER_DATA="${USER_HOME}/.usb_scanner"

if [ -d "${USER_DATA}" ]; then
    echo ""
    read -rp "Remove user scan history and reports at ${USER_DATA}? [y/N]: " answer2
    if [[ "${answer2,,}" == "y" ]]; then
        rm -rf "${USER_DATA}"
        info "User data removed."
    else
        info "User data preserved at ${USER_DATA}"
    fi
fi

echo ""
info "=== Uninstallation complete ==="
info "ClamAV packages were NOT removed (they may be used by other tools)."
info "To remove ClamAV: sudo apt remove clamav clamav-daemon"
