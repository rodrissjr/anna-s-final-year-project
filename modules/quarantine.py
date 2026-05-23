"""
quarantine.py — Secure quarantine management.

Threats detected by the scanner or heuristic module are:
  1. Hashed with SHA256 (file content, not filename).
  2. Moved to /var/quarantine/usb_scanner/ under the hash as the filename.
     No extension is preserved — this prevents accidental execution.
  3. Recorded in quarantine_index.json with full metadata.

The quarantine directory is owned by root with permissions 700 so only
the root-running daemon can read or write it.

Functions are also provided to restore a file to its original location
or permanently delete it (used by the GUI Quarantine Manager screen).
"""

import os
import json
import shutil
import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

# Default quarantine directory — configurable in settings.json
DEFAULT_QUARANTINE_DIR = "/var/quarantine/usb_scanner"

# Name of the JSON index file inside the quarantine directory
INDEX_FILENAME = "quarantine_index.json"


def _sha256_of_file(file_path: str) -> str:
    """
    Compute the SHA256 hash of a file's binary content.

    Reading in 64 KB chunks avoids loading large files into RAM all at once.

    Args:
        file_path: Absolute path to the file to hash.

    Returns:
        Lowercase hex SHA256 digest string (64 characters).

    Raises:
        OSError: If the file cannot be opened or read.
    """
    hasher = hashlib.sha256()
    chunk_size = 65536  # 64 KB read buffer

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break  # EOF reached
            hasher.update(chunk)

    return hasher.hexdigest()


def _load_index(quarantine_dir: str) -> dict:
    """
    Load and return the quarantine index JSON, or return an empty dict.

    The index maps SHA256 hash → metadata dict.

    Args:
        quarantine_dir: Path to the quarantine directory.

    Returns:
        Dictionary of {sha256: metadata} entries.
    """
    index_path = os.path.join(quarantine_dir, INDEX_FILENAME)
    if not os.path.exists(index_path):
        return {}
    try:
        with open(index_path, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as err:
        logger.error("Could not read quarantine index: %s", err)
        return {}


def _save_index(quarantine_dir: str, index: dict) -> None:
    """
    Write the quarantine index dict to quarantine_index.json.

    Args:
        quarantine_dir: Path to the quarantine directory.
        index:          The full index dict to serialise.
    """
    index_path = os.path.join(quarantine_dir, INDEX_FILENAME)
    try:
        with open(index_path, "w") as f:
            # indent=2 makes the file human-readable for academic inspection
            json.dump(index, f, indent=2)
    except OSError as err:
        logger.error("Could not write quarantine index: %s", err)


def ensure_quarantine_dir(quarantine_dir: str = DEFAULT_QUARANTINE_DIR) -> None:
    """
    Create the quarantine directory if it does not exist and set its permissions.

    This function must be called as root during installation.
    chmod 700 means only the owner (root) can read, write, or execute the
    directory — other users cannot list or access its contents at all.

    Args:
        quarantine_dir: Absolute path to create.
    """
    os.makedirs(quarantine_dir, exist_ok=True)
    # Set permissions: owner=rwx, group=---, other=--- (octal 0700)
    os.chmod(quarantine_dir, 0o700)
    logger.info("Quarantine directory ready: %s (chmod 700)", quarantine_dir)


def quarantine_file(
    file_path: str,
    threat_name: str,
    source_device: str,
    quarantine_dir: str = DEFAULT_QUARANTINE_DIR,
) -> Optional[str]:
    """
    Move a threat file into the quarantine directory, renamed to its SHA256 hash.

    Renaming to the hash rather than keeping the original name serves two purposes:
      a) Prevents accidental execution (no .exe, .bat, etc. extension).
      b) Provides a unique, collision-resistant identifier for the index.

    Args:
        file_path:      Absolute path to the file to quarantine.
        threat_name:    ClamAV or heuristic label, e.g. 'Eicar-Signature'.
        source_device:  Device node the file came from, e.g. '/dev/sdb1'.
        quarantine_dir: Destination directory (must exist, owned by root).

    Returns:
        The SHA256 hash string (the quarantined filename) on success, or
        None if the operation failed.
    """
    # Resolve the real path to prevent directory-traversal attacks
    real_path = os.path.realpath(file_path)

    if not os.path.isfile(real_path):
        logger.error("Quarantine requested for non-existent file: %s", real_path)
        return None

    try:
        sha256 = _sha256_of_file(real_path)
    except OSError as err:
        logger.error("Cannot hash %s: %s", real_path, err)
        return None

    # Destination path inside the quarantine directory — no extension
    dest_path = os.path.join(quarantine_dir, sha256)

    # If a file with this hash already exists, the same content is already quarantined
    if os.path.exists(dest_path):
        logger.warning("File already quarantined (same SHA256): %s", sha256)
        # Still remove the original so it is no longer on the USB
        try:
            os.remove(real_path)
        except OSError as err:
            logger.error("Could not remove duplicate threat from USB: %s", err)
        return sha256

    try:
        # shutil.move works across filesystem boundaries (USB → /var)
        shutil.move(real_path, dest_path)
        logger.info("Moved %s → %s", real_path, dest_path)
    except OSError as err:
        logger.error("Failed to move %s to quarantine: %s", real_path, err)
        return None

    # Update the index with metadata for this quarantined file
    index = _load_index(quarantine_dir)
    index[sha256] = {
        "original_path": real_path,
        "original_name": os.path.basename(real_path),
        "date_quarantined": datetime.now(timezone.utc).isoformat(),
        "threat_name": threat_name,
        "source_device": source_device,
    }
    _save_index(quarantine_dir, index)

    logger.info("Quarantined: %s → %s (threat: %s)", real_path, sha256, threat_name)
    return sha256


def restore_file(
    sha256: str,
    quarantine_dir: str = DEFAULT_QUARANTINE_DIR,
) -> bool:
    """
    Restore a quarantined file to its original path.

    This moves the hash-named file back to its recorded original location.
    Used by the GUI Quarantine Manager 'Restore' button.

    WARNING: Only restore files if you are certain they are safe.

    Args:
        sha256:         SHA256 hash of the file to restore (its quarantine filename).
        quarantine_dir: Quarantine directory path.

    Returns:
        True on success, False on failure.
    """
    index = _load_index(quarantine_dir)

    if sha256 not in index:
        logger.error("SHA256 not in quarantine index: %s", sha256)
        return False

    entry = index[sha256]
    original_path = entry.get("original_path", "")

    if not original_path:
        logger.error("No original_path in index entry for %s", sha256)
        return False

    quarantine_path = os.path.join(quarantine_dir, sha256)

    if not os.path.exists(quarantine_path):
        logger.error("Quarantined file not found on disk: %s", quarantine_path)
        return False

    # Re-create any parent directories that may have been removed since quarantine
    os.makedirs(os.path.dirname(original_path), exist_ok=True)

    try:
        shutil.move(quarantine_path, original_path)
    except OSError as err:
        logger.error("Restore failed for %s: %s", sha256, err)
        return False

    # Remove the entry from the index
    del index[sha256]
    _save_index(quarantine_dir, index)

    logger.info("Restored %s → %s", sha256, original_path)
    return True


def delete_quarantined_file(
    sha256: str,
    quarantine_dir: str = DEFAULT_QUARANTINE_DIR,
) -> bool:
    """
    Permanently delete a quarantined file and remove it from the index.

    This action is irreversible.  The GUI must confirm with the user before
    calling this function.

    Args:
        sha256:         SHA256 hash (filename) of the file to delete.
        quarantine_dir: Quarantine directory path.

    Returns:
        True on success, False on failure.
    """
    index = _load_index(quarantine_dir)

    if sha256 not in index:
        logger.error("Delete requested for unknown SHA256: %s", sha256)
        return False

    quarantine_path = os.path.join(quarantine_dir, sha256)

    try:
        if os.path.exists(quarantine_path):
            os.remove(quarantine_path)  # permanent, unrecoverable deletion
            logger.info("Permanently deleted quarantined file: %s", quarantine_path)
        else:
            logger.warning("File not on disk (removing from index only): %s", sha256)
    except OSError as err:
        logger.error("Could not delete %s: %s", quarantine_path, err)
        return False

    del index[sha256]
    _save_index(quarantine_dir, index)
    return True


def list_quarantine(quarantine_dir: str = DEFAULT_QUARANTINE_DIR) -> list:
    """
    Return a list of all entries in the quarantine index.

    Each entry is a dict with keys:
        sha256, original_path, original_name, date_quarantined,
        threat_name, source_device.

    Args:
        quarantine_dir: Quarantine directory path.

    Returns:
        List of entry dicts, newest first (sorted by date_quarantined descending).
    """
    index = _load_index(quarantine_dir)
    entries = []

    for sha256, meta in index.items():
        entry = {"sha256": sha256}
        entry.update(meta)
        entries.append(entry)

    # Sort newest first so the GUI shows the most recent quarantine at the top
    entries.sort(key=lambda e: e.get("date_quarantined", ""), reverse=True)
    return entries
