"""
database.py — SQLite scan history persistence.

Every completed scan is recorded in a local SQLite database so the user
can review past scan results in the History screen.

Schema (single table 'scans'):
    id              INTEGER PRIMARY KEY AUTOINCREMENT
    scan_date       TEXT    — ISO 8601 timestamp of scan start
    device_node     TEXT    — e.g. /dev/sdb1
    device_vendor   TEXT    — from udev
    device_product  TEXT    — from udev
    mount_point     TEXT    — e.g. /media/user/USB
    files_scanned   INTEGER — total files examined
    infected_count  INTEGER — ClamAV hits
    suspicious_count INTEGER — heuristic hits
    duration_sec    REAL    — scan duration in seconds
    timed_out       INTEGER — 1 if soft timeout was hit
    report_path     TEXT    — path to the auto-saved .txt report

sqlite3 is part of Python's standard library — no extra installation needed.
"""

import os
import sqlite3
import logging
from datetime import datetime, timezone
from typing import List, Optional

logger = logging.getLogger(__name__)

# Default database location (~ expanded at runtime)
DEFAULT_DB_PATH = os.path.expanduser("~/.usb_scanner/history.db")

# SQL to create the scans table if it does not already exist.
# 'IF NOT EXISTS' makes this safe to call on every startup.
_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_date        TEXT    NOT NULL,
    device_node      TEXT,
    device_vendor    TEXT,
    device_product   TEXT,
    mount_point      TEXT,
    files_scanned    INTEGER DEFAULT 0,
    infected_count   INTEGER DEFAULT 0,
    suspicious_count INTEGER DEFAULT 0,
    duration_sec     REAL    DEFAULT 0.0,
    timed_out        INTEGER DEFAULT 0,
    report_path      TEXT
);
"""


def _get_connection(db_path: str) -> sqlite3.Connection:
    """
    Open (or create) the SQLite database file and return a connection.

    We enable WAL (Write-Ahead Logging) journal mode so that reads do not
    block writes — important because the GUI may read history while the
    daemon is writing a new scan record.

    Args:
        db_path: Filesystem path to the .db file.

    Returns:
        Open sqlite3.Connection with row_factory set to Row for dict-like access.
    """
    os.makedirs(os.path.dirname(db_path), exist_ok=True)  # ensure parent dir exists
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row  # rows accessible as dict-like objects
    conn.execute("PRAGMA journal_mode=WAL;")  # allow concurrent readers
    return conn


def initialise_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """
    Ensure the database file and schema exist.

    Safe to call multiple times — uses CREATE TABLE IF NOT EXISTS.

    Args:
        db_path: Path to the SQLite database file.
    """
    conn = _get_connection(db_path)
    try:
        conn.execute(_CREATE_TABLE_SQL)
        conn.commit()
        logger.info("Database initialised at %s", db_path)
    except sqlite3.Error as err:
        logger.error("Database initialisation failed: %s", err)
    finally:
        conn.close()


def record_scan(
    scan_date: str,
    device_node: str,
    device_vendor: str,
    device_product: str,
    mount_point: str,
    files_scanned: int,
    infected_count: int,
    suspicious_count: int,
    duration_sec: float,
    timed_out: bool,
    report_path: str,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[int]:
    """
    Insert a new scan record and return its auto-incremented row ID.

    Args:
        scan_date:        ISO 8601 scan start time string.
        device_node:      Block device, e.g. '/dev/sdb1'.
        device_vendor:    USB vendor from udev.
        device_product:   USB product name from udev.
        mount_point:      Mount directory, e.g. '/media/user/USB'.
        files_scanned:    Total files the scanner examined.
        infected_count:   ClamAV-detected threats.
        suspicious_count: Heuristic-flagged files.
        duration_sec:     Wall-clock scan time.
        timed_out:        Whether the soft timeout was reached.
        report_path:      Path to the auto-saved .txt report.
        db_path:          Database file path.

    Returns:
        The new row's integer ID, or None on error.
    """
    sql = """
    INSERT INTO scans
        (scan_date, device_node, device_vendor, device_product,
         mount_point, files_scanned, infected_count, suspicious_count,
         duration_sec, timed_out, report_path)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)
    """
    params = (
        scan_date, device_node, device_vendor, device_product,
        mount_point, files_scanned, infected_count, suspicious_count,
        duration_sec, 1 if timed_out else 0, report_path,
    )

    conn = _get_connection(db_path)
    try:
        cursor = conn.execute(sql, params)
        conn.commit()
        row_id = cursor.lastrowid
        logger.info("Scan recorded in DB: row_id=%d", row_id)
        return row_id
    except sqlite3.Error as err:
        logger.error("Failed to record scan: %s", err)
        return None
    finally:
        conn.close()


def fetch_all_scans(db_path: str = DEFAULT_DB_PATH) -> List[dict]:
    """
    Return all scan records, newest first.

    Used by the History screen to populate its table.

    Args:
        db_path: Database file path.

    Returns:
        List of row dicts, each with the columns of the 'scans' table.
    """
    sql = "SELECT * FROM scans ORDER BY id DESC"
    conn = _get_connection(db_path)
    try:
        rows = conn.execute(sql).fetchall()
        # Convert sqlite3.Row objects to plain dicts for ease of use in the GUI
        return [dict(row) for row in rows]
    except sqlite3.Error as err:
        logger.error("Failed to fetch scans: %s", err)
        return []
    finally:
        conn.close()


def fetch_scan_by_id(scan_id: int, db_path: str = DEFAULT_DB_PATH) -> Optional[dict]:
    """
    Return a single scan record by its primary key.

    Args:
        scan_id: The integer ID of the scan row.
        db_path: Database file path.

    Returns:
        A dict with the row's columns, or None if not found.
    """
    sql = "SELECT * FROM scans WHERE id = ?"
    conn = _get_connection(db_path)
    try:
        row = conn.execute(sql, (scan_id,)).fetchone()
        return dict(row) if row else None
    except sqlite3.Error as err:
        logger.error("Failed to fetch scan id=%d: %s", scan_id, err)
        return None
    finally:
        conn.close()
