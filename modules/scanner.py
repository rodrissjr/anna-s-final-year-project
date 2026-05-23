"""
scanner.py — ClamAV subprocess wrapper.

Responsibilities:
  - Attempt to scan via clamdscan (clamd daemon, keeps sigs in RAM → fast).
  - Fall back to clamscan if the daemon socket is unavailable.
  - Apply a soft timeout of N seconds (configurable).
  - Parse ClamAV output into structured ScanResult objects.
  - Run the scan in a worker thread; communicate progress via a callback.

ClamAV output format (one line per file):
    /path/to/file: Malware.Name FOUND
    /path/to/file: OK
    /path/to/file: ERROR

Summary lines at the end:
    ----------- SCAN SUMMARY -----------
    Known viruses: 8630892
    ...
    Infected files: 1
"""

import os
import re
import time
import logging
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Callable, List, Optional

logger = logging.getLogger(__name__)

# Regex to parse individual ClamAV result lines.
# Groups: (file_path, verdict)  where verdict is e.g. "Eicar-Signature FOUND" or "OK"
_RESULT_LINE_RE = re.compile(r"^(.+): (.+)$")

# Marker that separates per-file results from the summary block
_SUMMARY_MARKER = "----------- SCAN SUMMARY -----------"


@dataclass
class FileThreat:
    """Represents a single file found to be infected by ClamAV."""
    path: str                    # Full path of the file on the USB
    threat_name: str             # ClamAV threat label, e.g. 'Eicar-Signature'
    severity: str = "CRITICAL"   # ClamAV detections are always CRITICAL (known signature)
    action: str = "pending"      # 'quarantined', 'skipped', or 'error'


@dataclass
class ScanResult:
    """Aggregated result of a complete scan."""
    mount_point: str
    device_node: str
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
    files_scanned: int = 0
    threats: List[FileThreat] = field(default_factory=list)
    timed_out: bool = False
    error_message: str = ""
    raw_output: str = ""

    @property
    def duration(self) -> float:
        """Elapsed scan time in seconds."""
        return self.end_time - self.start_time

    @property
    def infected_count(self) -> int:
        """Number of ClamAV-detected infected files."""
        return len(self.threats)


def _clamd_socket_available(socket_path: str) -> bool:
    """
    Return True if the clamd Unix domain socket file exists.

    This does not guarantee the daemon is responsive, but a missing socket
    file is a reliable indicator that clamd is not running.

    Args:
        socket_path: Filesystem path to the clamd socket, e.g.
                     '/var/run/clamav/clamd.ctl'.

    Returns:
        True if the socket file exists, False otherwise.
    """
    return os.path.exists(socket_path)


def _parse_clam_output(output: str) -> tuple[int, List[FileThreat]]:
    """
    Parse ClamAV stdout into a (files_scanned_count, threats_list) tuple.

    We read each line until we hit the summary marker, then extract
    'Infected files' from the summary.

    Args:
        output: Raw stdout string from clamdscan or clamscan.

    Returns:
        Tuple of (total files scanned, list of FileThreat objects).
    """
    threats: List[FileThreat] = []
    files_scanned = 0
    in_summary = False

    for line in output.splitlines():
        line = line.strip()

        if line == _SUMMARY_MARKER:
            in_summary = True
            continue

        if in_summary:
            # Extract "Scanned files: N" from summary block
            if line.startswith("Scanned files:"):
                try:
                    files_scanned = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            continue

        # Parse individual file result lines
        match = _RESULT_LINE_RE.match(line)
        if not match:
            continue

        file_path, verdict = match.group(1), match.group(2)

        if verdict.endswith(" FOUND"):
            # Strip " FOUND" suffix to get the clean threat name
            threat_name = verdict[:-6].strip()
            threats.append(FileThreat(path=file_path, threat_name=threat_name))
        # "OK" and "ERROR" lines are not collected as threats

    return files_scanned, threats


class Scanner:
    """
    Wraps ClamAV command-line tools to scan a directory path.

    The scan runs in a worker thread.  Progress updates are delivered via
    an optional progress_callback(current_file: str, elapsed: float).
    """

    def __init__(
        self,
        socket_path: str = "/var/run/clamav/clamd.ctl",
        timeout_seconds: int = 5,
        fallback_enabled: bool = True,
    ) -> None:
        """
        Args:
            socket_path:       Path to clamd's Unix socket.
            timeout_seconds:   Soft scan timeout; process is killed after this.
            fallback_enabled:  If True, fall back to clamscan when clamd is unavailable.
        """
        self._socket_path = socket_path
        self._timeout = timeout_seconds
        self._fallback = fallback_enabled
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        """Signal the running scan to abort at the next opportunity."""
        self._cancel_event.set()

    def scan(
        self,
        mount_point: str,
        device_node: str,
        progress_callback: Optional[Callable[[str, float], None]] = None,
    ) -> ScanResult:
        """
        Scan mount_point using ClamAV and return a ScanResult.

        Tries clamdscan first; falls back to clamscan if the daemon socket
        is absent and fallback is enabled.

        Args:
            mount_point:       Directory to scan (e.g. '/media/user/USBDRIVE').
            device_node:       Block device path (e.g. '/dev/sdb1') for metadata.
            progress_callback: Optional callable(current_file, elapsed_seconds).

        Returns:
            A populated ScanResult object.
        """
        # Validate path to prevent directory traversal
        real_path = os.path.realpath(mount_point)
        if not os.path.isdir(real_path):
            result = ScanResult(mount_point=mount_point, device_node=device_node)
            result.error_message = f"Mount point does not exist: {real_path}"
            result.end_time = time.time()
            return result

        self._cancel_event.clear()

        # Choose clamdscan (fast, daemon-backed) or clamscan (slower, standalone)
        if _clamd_socket_available(self._socket_path):
            return self._run_clamdscan(real_path, device_node, progress_callback)
        elif self._fallback:
            logger.warning("clamd socket not found; falling back to clamscan")
            return self._run_clamscan(real_path, device_node, progress_callback)
        else:
            result = ScanResult(mount_point=real_path, device_node=device_node)
            result.error_message = "clamd unavailable and fallback disabled"
            result.end_time = time.time()
            return result

    def _run_clamdscan(
        self,
        path: str,
        device_node: str,
        progress_callback: Optional[Callable[[str, float], None]],
    ) -> ScanResult:
        """
        Execute clamdscan against path and return a ScanResult.

        clamdscan talks to the running clamd daemon over a Unix socket.
        The daemon has virus signatures pre-loaded in RAM, so scan startup
        is near-instant — this is how we achieve the ≤5 second target.

        Args:
            path:              Validated directory path to scan.
            device_node:       Block device node for metadata.
            progress_callback: Optional progress update callable.

        Returns:
            Populated ScanResult.
        """
        cmd = [
            "clamdscan",
            "--recursive",
            "--stdout",
            path,
        ]
        return self._execute_scan(cmd, path, device_node, progress_callback)

    def _run_clamscan(
        self,
        path: str,
        device_node: str,
        progress_callback: Optional[Callable[[str, float], None]],
    ) -> ScanResult:
        """
        Execute clamscan (standalone, no daemon) against path.

        Slower than clamdscan because it loads the signature database from
        disk on every invocation (~1–2 seconds overhead).

        Args:
            path:              Validated directory path to scan.
            device_node:       Block device node for metadata.
            progress_callback: Optional progress update callable.

        Returns:
            Populated ScanResult.
        """
        cmd = [
            "clamscan",
            "--recursive",
            "--stdout",
            path,
        ]
        return self._execute_scan(cmd, path, device_node, progress_callback)

    def _execute_scan(
        self,
        cmd: List[str],
        path: str,
        device_node: str,
        progress_callback: Optional[Callable[[str, float], None]],
    ) -> ScanResult:
        """
        Run a ClamAV command, stream its output line-by-line, and return results.

        We use subprocess.Popen (not subprocess.run) so we can read stdout
        line-by-line in real time for progress reporting without waiting for
        the process to finish first.

        Args:
            cmd:               The command list to execute.
            path:              The scanned directory (stored in result).
            device_node:       Block device node (stored in result).
            progress_callback: Optional callable for real-time progress.

        Returns:
            Populated ScanResult.
        """
        result = ScanResult(mount_point=path, device_node=device_node)
        start = time.time()
        all_output_lines: List[str] = []

        try:
            # Start the ClamAV subprocess; capture stdout; stderr goes to /dev/null
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,           # decode bytes to str automatically
                bufsize=1,           # line-buffered for real-time streaming
            )

            # Read output line-by-line until the process ends or we time out
            while True:
                # Check for user-requested cancellation
                if self._cancel_event.is_set():
                    proc.kill()
                    result.error_message = "Scan cancelled by user"
                    logger.info("Scan cancelled")
                    break

                elapsed = time.time() - start

                # Soft timeout: kill the process if we exceed the limit
                if elapsed > self._timeout:
                    proc.kill()
                    result.timed_out = True
                    logger.warning("Scan timed out after %.1f seconds", elapsed)
                    break

                line = proc.stdout.readline()  # blocks briefly for next line
                if line == "" and proc.poll() is not None:
                    # Empty string + process ended = EOF
                    break

                line = line.rstrip("\n")
                if line:
                    all_output_lines.append(line)
                    # Deliver current file to the GUI progress screen
                    if progress_callback and not line.startswith("---"):
                        progress_callback(line, elapsed)

            proc.wait(timeout=2)  # ensure the process has fully exited

        except FileNotFoundError:
            # The clamdscan/clamscan binary is not installed
            result.error_message = f"Command not found: {cmd[0]}. Is ClamAV installed?"
            logger.error(result.error_message)
        except subprocess.TimeoutExpired:
            result.error_message = "Process did not exit after kill signal"
            logger.error(result.error_message)
        except Exception as exc:  # noqa: BLE001
            result.error_message = f"Unexpected scan error: {exc}"
            logger.exception(result.error_message)

        result.end_time = time.time()
        raw = "\n".join(all_output_lines)
        result.raw_output = raw
        result.files_scanned, result.threats = _parse_clam_output(raw)

        logger.info(
            "Scan complete: %d files, %d threat(s), %.2fs",
            result.files_scanned,
            result.infected_count,
            result.duration,
        )
        return result
