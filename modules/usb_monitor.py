"""
usb_monitor.py — USB storage device detection via pyudev.

Responsibilities:
  - Create a udev monitor on the 'block' subsystem.
  - Filter for USB storage devices (ID_BUS == 'usb', action == 'add').
  - Poll /proc/mounts until the device receives a mount point.
  - Invoke a caller-supplied callback with the resolved mount point.

This module is imported by daemon.py and runs in the background daemon process.
"""

import os
import time
import logging
import threading
from typing import Callable, Optional

import pyudev  # udev Python bindings — detects hardware events without polling

logger = logging.getLogger(__name__)

# Maximum seconds to wait for a USB device to appear in /proc/mounts after udev fires.
MOUNT_POLL_TIMEOUT = 15
# How often (in seconds) to re-check /proc/mounts while waiting.
MOUNT_POLL_INTERVAL = 0.5


def _find_mount_point(device_node: str) -> Optional[str]:
    """
    Search /proc/mounts for a line whose first field matches device_node.

    /proc/mounts is a live kernel file; each line has the format:
        <device>  <mount_point>  <fs_type>  <options>  0 0

    Args:
        device_node: Kernel device path, e.g. '/dev/sdb1'.

    Returns:
        The mount point string if found, otherwise None.
    """
    try:
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                # parts[0] = device, parts[1] = mount point
                if len(parts) >= 2 and parts[0] == device_node:
                    return parts[1]
    except OSError as err:
        logger.error("Cannot read /proc/mounts: %s", err)
    return None


def _wait_for_mount(device_node: str) -> Optional[str]:
    """
    Poll /proc/mounts until device_node is mounted or the timeout expires.

    The kernel may take a moment to mount the device after udev fires the
    'add' event, so we poll rather than checking only once.

    Args:
        device_node: Kernel device path, e.g. '/dev/sdb1'.

    Returns:
        Mount point string on success, None on timeout.
    """
    deadline = time.time() + MOUNT_POLL_TIMEOUT
    while time.time() < deadline:
        mount_point = _find_mount_point(device_node)
        if mount_point:
            logger.info("Device %s mounted at %s", device_node, mount_point)
            return mount_point
        time.sleep(MOUNT_POLL_INTERVAL)  # wait briefly before retrying
    logger.warning("Timed out waiting for %s to mount", device_node)
    return None


def _is_usb_storage(device: pyudev.Device) -> bool:
    """
    Return True only for USB storage partition/disk devices we should scan.

    We first confirm this is a block storage device (partition or disk),
    then check whether it or any of its udev ancestors sits on the USB bus.
    Walking ancestors is necessary because the DEVTYPE=="partition" node
    rarely carries ID_BUS itself — that property lives on a parent node.

    Args:
        device: A pyudev Device object for the event.

    Returns:
        True if this device should be scanned.
    """
    dev_type = device.get("DEVTYPE", "")
    dev_node = device.device_node  # e.g. /dev/sdb1

    if dev_type not in ("partition", "disk"):
        return False
    if not dev_node or not os.path.exists(dev_node):
        return False

    # Fast path: ID_BUS is set directly on this node
    if device.get("ID_BUS", "") == "usb":
        return True

    # Walk parent devices — the block device itself may not carry ID_BUS=usb
    # but a grandparent (usb-storage → usb) will.
    try:
        for ancestor in device.ancestors:
            if ancestor.get("ID_BUS", "") == "usb":
                return True
            if ancestor.subsystem == "usb":
                return True
    except Exception as exc:
        logger.debug("Ancestor walk failed for %s: %s", dev_node, exc)

    return False


class USBMonitor:
    """
    Monitors udev events and calls on_usb_inserted when a USB storage
    device is inserted and successfully mounted.

    Usage:
        monitor = USBMonitor(callback=my_scan_function)
        monitor.start()   # non-blocking; runs in a daemon thread
        ...
        monitor.stop()
    """

    def __init__(self, on_usb_inserted: Callable[[str, str], None]) -> None:
        """
        Initialise the monitor.

        Args:
            on_usb_inserted: Callable invoked with (device_node, mount_point)
                             when a USB device is detected and mounted.
        """
        self._callback = on_usb_inserted
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Start the udev monitoring loop in a background daemon thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._monitor_loop,
            name="USBMonitorThread",
            daemon=True,  # exits automatically when main process exits
        )
        self._thread.start()
        logger.info("USB monitor started")

    def stop(self) -> None:
        """Signal the monitoring loop to stop cleanly."""
        self._stop_event.set()
        logger.info("USB monitor stop requested")

    def _monitor_loop(self) -> None:
        """
        Core udev event loop.

        Creates a pyudev Context and Monitor, filters for 'block' subsystem
        add-events, then polls with a 1-second timeout so the stop event can
        interrupt the loop cleanly.  Each qualifying event is dispatched to a
        new thread so we never block the udev listener.
        """
        context = pyudev.Context()  # access point for the udev library
        monitor = pyudev.Monitor.from_netlink(context)  # listen via netlink socket
        monitor.filter_by(subsystem="block")  # only block-device events

        monitor.start()
        logger.info("Listening for udev block events...")

        # Use poll(timeout=1.0) so _stop_event can cleanly interrupt the loop.
        # poll() returns None on timeout, a Device on event.
        while not self._stop_event.is_set():
            device = monitor.poll(timeout=1.0)
            if device is None:
                continue  # timeout — check stop_event and poll again

            # Only process 'add' events (device inserted, not removed/changed)
            if device.action != "add":
                continue

            logger.debug(
                "udev block event: action=%s node=%s DEVTYPE=%s ID_BUS=%s",
                device.action,
                device.device_node,
                device.get("DEVTYPE", "?"),
                device.get("ID_BUS", "?"),
            )

            if not _is_usb_storage(device):
                continue

            dev_node = device.device_node
            logger.info("USB storage device detected: %s", dev_node)

            # Dispatch mount-waiting and callback in a separate thread so we
            # can continue listening for further insertions immediately.
            threading.Thread(
                target=self._handle_device,
                args=(dev_node,),
                daemon=True,
            ).start()

    def _handle_device(self, device_node: str) -> None:
        """
        Wait for the device to mount, then invoke the caller's callback.

        Args:
            device_node: Kernel device path, e.g. '/dev/sdb1'.
        """
        mount_point = _wait_for_mount(device_node)
        if mount_point is None:
            logger.error("Could not resolve mount point for %s; skipping scan", device_node)
            return

        try:
            # Hand off to daemon.py's scan trigger
            self._callback(device_node, mount_point)
        except Exception as exc:  # noqa: BLE001 — log unexpected errors without crashing the monitor
            logger.exception("Error in USB insertion callback: %s", exc)
