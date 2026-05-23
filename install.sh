#!/usr/bin/env bash
# install.sh — One-shot installer for USB Malware Scanner [0116]
# Must be run as root: sudo ./install.sh
# -e: exit on any error  -u: treat unset variables as errors

set -eu

# ── Color helpers ─────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()    { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ── Root check ───────────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    error "This script must be run as root.  Use: sudo ./install.sh"
fi

INSTALL_DIR="/opt/usb_malware_scanner"
VENV_DIR="${INSTALL_DIR}/venv"
QUARANTINE_DIR="/var/quarantine/usb_scanner"
LOG_FILE="/var/log/usb_scanner.log"
SERVICE_FILE="/etc/systemd/system/usb-scanner.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info "=== USB Malware Scanner [0116] Installer ==="
info "Source directory : ${SCRIPT_DIR}"
info "Install directory: ${INSTALL_DIR}"
info "Venv directory   : ${VENV_DIR}"

# ── Step 1: System package dependencies ──────────────────────────────────────
info "Updating package list…"
apt-get update -qq

info "Installing system dependencies…"
apt-get install -y \
    clamav \
    clamav-daemon \
    python3 \
    python3-venv \
    python3-tk \
    libnotify-bin \
    udev \
    udisks2

# ── Step 2: Virus definition update ──────────────────────────────────────────
info "Updating ClamAV virus definitions (this may take a few minutes)…"
# Stop freshclam service so we can run freshclam manually without conflicts
systemctl stop clamav-freshclam 2>/dev/null || true
freshclam || warn "freshclam failed — continuing. Run 'sudo freshclam' manually."
systemctl start clamav-freshclam 2>/dev/null || true

# ── Step 3: Enable ClamAV daemon ─────────────────────────────────────────────
info "Enabling and starting clamav-daemon…"
systemctl enable clamav-daemon
systemctl start  clamav-daemon
sleep 2
if systemctl is-active --quiet clamav-daemon; then
    info "clamav-daemon is running."
else
    warn "clamav-daemon did not start cleanly. Check: journalctl -u clamav-daemon"
fi

# ── Step 4: Copy project to install directory ─────────────────────────────────
info "Copying project to ${INSTALL_DIR}…"
if [ -d "${INSTALL_DIR}" ]; then
    # Preserve the existing venv to avoid re-installing packages on every upgrade
    rm -rf "${INSTALL_DIR}/modules" "${INSTALL_DIR}/gui"
fi
mkdir -p "${INSTALL_DIR}"
cp -r "${SCRIPT_DIR}/." "${INSTALL_DIR}/"
# Set ownership to root; world-readable so 'sudo -u user python3 main.py' works
chown -R root:root "${INSTALL_DIR}"
chmod -R 755 "${INSTALL_DIR}"
# Protect config from unprivileged writes
chmod 644 "${INSTALL_DIR}/config/settings.json"

# ── Step 5: Python virtual environment ───────────────────────────────────────
# Debian 12+ blocks system-wide pip installs (PEP 668 / externally-managed).
# We create an isolated venv inside INSTALL_DIR instead.
#
# --system-site-packages: lets the venv see python3-tk installed via apt,
# which cannot be installed through pip.
info "Creating Python virtual environment at ${VENV_DIR}…"
python3 -m venv --system-site-packages "${VENV_DIR}"

info "Upgrading pip inside venv…"
"${VENV_DIR}/bin/pip" install --quiet --upgrade pip

info "Installing Python requirements into venv…"
"${VENV_DIR}/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"

# Print installed packages so the user can confirm pyudev + reportlab are present
INSTALLED=$( "${VENV_DIR}/bin/pip" list --format=columns 2>/dev/null \
             | awk 'NR>2 {print $1}' | tr '\n' ' ' )
info "Venv packages: ${INSTALLED}"

# ── Step 6: Quarantine directory ──────────────────────────────────────────────
info "Creating quarantine directory at ${QUARANTINE_DIR}…"
mkdir -p "${QUARANTINE_DIR}"
chown root:root "${QUARANTINE_DIR}"
chmod 700 "${QUARANTINE_DIR}"   # only root can read/write/list this directory

# ── Step 7: Log file ──────────────────────────────────────────────────────────
info "Creating log file at ${LOG_FILE}…"
touch "${LOG_FILE}"
chown root:root "${LOG_FILE}"
chmod 644 "${LOG_FILE}"         # root writes; users can read for debugging

# ── Step 8: User report/history directories ───────────────────────────────────
REAL_USER="${SUDO_USER:-$USER}"
USER_HOME=$(getent passwd "${REAL_USER}" | cut -d: -f6)
info "Creating user directories for ${REAL_USER}…"
mkdir -p "${USER_HOME}/.usb_scanner/reports"
chown -R "${REAL_USER}:${REAL_USER}" "${USER_HOME}/.usb_scanner"

# ── Step 9: Install systemd service ──────────────────────────────────────────
info "Installing systemd service unit…"
cp "${INSTALL_DIR}/usb-scanner.service" "${SERVICE_FILE}"

# Rewrite ExecStart and WorkingDirectory to match actual install paths.
# The source service file has placeholder /opt paths; sed makes them exact.
sed -i \
    -e "s|ExecStart=.*daemon\.py|ExecStart=${VENV_DIR}/bin/python3 ${INSTALL_DIR}/daemon.py|g" \
    -e "s|WorkingDirectory=.*|WorkingDirectory=${INSTALL_DIR}|g" \
    "${SERVICE_FILE}"

chmod 644 "${SERVICE_FILE}"
systemctl daemon-reload
systemctl enable usb-scanner.service
systemctl start  usb-scanner.service
sleep 2
if systemctl is-active --quiet usb-scanner.service; then
    info "usb-scanner.service is running."
else
    warn "usb-scanner.service did not start. Check: journalctl -u usb-scanner"
fi

# ── Done ─────────────────────────────────────────────────────────────────────
echo ""
info "=== Installation complete ==="
info "  - Project installed at : ${INSTALL_DIR}"
info "  - Python venv          : ${VENV_DIR}"
info "  - Quarantine directory : ${QUARANTINE_DIR}"
info "  - Log file             : ${LOG_FILE}"
info "  - Service status       : $(systemctl is-active usb-scanner.service)"
echo ""
info "To verify: sudo systemctl status usb-scanner.service"
info "Recommended: sudo reboot"
