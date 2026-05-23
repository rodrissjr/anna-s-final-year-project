"""
reporter.py — Scan report generation (.txt and .pdf).

Every completed scan automatically produces a .txt report saved to
~/.usb_scanner/reports/scan_<timestamp>.txt.

If the user chooses to save a copy via the GUI dialog, this module also
renders a formatted PDF using the ReportLab library.

Report content (per requirements §3.5):
  - Date/time (ISO 8601)
  - Device name, vendor, mount point
  - Total files scanned
  - Threat count split by Infected vs Suspicious
  - Per-threat detail: name, path, action taken
  - Heuristic warnings list
  - Scan duration
"""

import os
import logging
from datetime import datetime, timezone
from typing import List, Optional

from modules.scanner import ScanResult, FileThreat
from modules.heuristic import HeuristicHit, list_all_files

logger = logging.getLogger(__name__)

# Default directory for auto-saved reports (~ is expanded at runtime)
DEFAULT_REPORT_DIR = os.path.expanduser("~/.usb_scanner/reports")


def _ensure_report_dir(report_dir: str) -> None:
    """Create the report directory if it does not exist."""
    os.makedirs(report_dir, exist_ok=True)


def _format_txt_report(
    scan_result: ScanResult,
    heuristic_hits: List[HeuristicHit],
    device_vendor: str = "Unknown",
    device_name: str = "Unknown",
    all_files: Optional[List[str]] = None,
) -> str:
    """
    Build the plain-text report content as a single string.

    Args:
        scan_result:    Completed ScanResult from scanner.py.
        heuristic_hits: List of HeuristicHit objects from heuristic.py.
        device_vendor:  USB vendor string from udev (may be 'Unknown').
        device_name:    USB product name from udev (may be 'Unknown').
        all_files:      Full list of file paths on the USB (for complete listing).
                        If None, listing is skipped.

    Returns:
        Formatted multi-line string ready to be written to a .txt file.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    sep = "=" * 60
    thin = "-" * 60

    lines = [
        sep,
        "  USB MALWARE SCANNER [0116] — SCAN REPORT",
        sep,
        f"  Report generated : {now_iso}",
        f"  Scan started     : {datetime.fromtimestamp(scan_result.start_time).isoformat()}",
        f"  Scan duration    : {scan_result.duration:.2f} seconds",
        thin,
        "  DEVICE INFORMATION",
        thin,
        f"  Device node      : {scan_result.device_node}",
        f"  Vendor           : {device_vendor}",
        f"  Product          : {device_name}",
        f"  Mount point      : {scan_result.mount_point}",
        thin,
        "  SCAN SUMMARY",
        thin,
        f"  Total files scanned  : {scan_result.files_scanned}",
        f"  Infected (ClamAV)    : {len(scan_result.threats)}",
        f"  Suspicious (Heur.)   : {len(heuristic_hits)}",
        f"  Scan timed out       : {'YES' if scan_result.timed_out else 'No'}",
    ]

    if scan_result.error_message:
        lines.append(f"  Error                : {scan_result.error_message}")

    # ── ClamAV Threats ──────────────────────────────────────────────────
    lines += [thin, "  INFECTED FILES (ClamAV Detection)", thin]
    if scan_result.threats:
        for i, threat in enumerate(scan_result.threats, start=1):
            lines += [
                f"  [{i}] File   : {threat.path}",
                f"       Threat : {threat.threat_name}",
                f"       Action : {threat.action}",
                "",
            ]
    else:
        lines.append("  None — no malware signatures detected.")

    # ── Heuristic Hits ──────────────────────────────────────────────────
    lines += [thin, "  SUSPICIOUS FILES (Heuristic Analysis)", thin]
    if heuristic_hits:
        for i, hit in enumerate(heuristic_hits, start=1):
            lines += [
                f"  [{i}] File   : {hit.path}",
                f"       Reason : {hit.reason}",
                f"       Rule   : {hit.rule}",
                f"       Action : {hit.action}",
                "",
            ]
    else:
        lines.append("  None — no heuristic rules triggered.")

    # ── Complete File Listing ────────────────────────────────────────────
    # Build lookup sets for fast cross-referencing
    infected_paths   = {t.path for t in scan_result.threats}
    suspicious_paths = {h.path for h in heuristic_hits}

    files_to_list = all_files if all_files is not None else []
    if not files_to_list:
        # Fall back to using scan_result mount_point if all_files not provided
        if os.path.isdir(scan_result.mount_point):
            files_to_list = list_all_files(scan_result.mount_point)

    if files_to_list:
        total = len(files_to_list)
        infected_count   = sum(1 for f in files_to_list if f in infected_paths)
        suspicious_count = sum(1 for f in files_to_list if f in suspicious_paths
                               and f not in infected_paths)
        clean_count      = total - infected_count - suspicious_count

        lines += [
            sep,
            f"  COMPLETE FILE LISTING  ({total} file(s) total — "
            f"{infected_count} INFECTED | {suspicious_count} SUSPICIOUS | {clean_count} CLEAN)",
            sep,
            f"  {'STATUS':<12}  FILE",
            f"  {'-'*12}  {'-'*52}",
        ]

        for fpath in sorted(files_to_list):
            rel = fpath.replace(scan_result.mount_point, "").lstrip("/")
            if fpath in infected_paths:
                # Find the matching threat name(s)
                reasons = [t.threat_name for t in scan_result.threats if t.path == fpath]
                tag = f"[INFECTED]   {rel}"
                if reasons:
                    tag += f"  →  {', '.join(reasons)}"
            elif fpath in suspicious_paths:
                reasons = [h.reason for h in heuristic_hits if h.path == fpath]
                tag = f"[SUSPICIOUS] {rel}"
                if reasons:
                    # Show first reason to keep line length reasonable
                    tag += f"  →  {reasons[0]}"
            else:
                tag = f"[CLEAN]      {rel}"
            lines.append(f"  {tag}")
        lines.append("")

    # ── Security Recommendations ─────────────────────────────────────────
    lines += [sep, "  SECURITY RECOMMENDATIONS", sep]

    has_malware    = bool(scan_result.threats)
    has_suspicious = bool(heuristic_hits)

    if has_malware:
        lines += [
            "  IMMEDIATE ACTION REQUIRED — MALWARE DETECTED:",
            "  1. Do NOT connect this USB drive to any other computer.",
            "  2. All detected malware has been quarantined automatically.",
            "  3. Notify your IT / Security team immediately.",
            "  4. Investigate the source of the infected USB drive.",
            "  5. Run a full antivirus scan on any computer that previously used",
            "     this drive to rule out lateral spread.",
            "  6. Check system and network logs for signs of data exfiltration.",
            "  7. Consider destroying or professionally reformatting the USB drive.",
            "  8. Report the incident to management per your incident-response policy.",
        ]
    elif has_suspicious:
        lines += [
            "  ACTION ADVISED — SUSPICIOUS FILES DETECTED:",
            "  1. Do NOT execute any files from this USB drive.",
            "  2. Have your IT team review the quarantined suspicious files.",
            "  3. Verify the source and legitimacy of all flagged files.",
            "  4. Monitor connected systems for unusual activity.",
            "  5. Escalate to your security team if the source is unknown.",
        ]
    else:
        lines += [
            "  USB DRIVE IS CLEAN — SAFE TO USE:",
            "  - No malware or suspicious files were detected.",
            "  - ClamAV signature scan and heuristic analysis both passed.",
            "  - Best practice: only use USB drives from known, trusted sources.",
            "  - Keep your antivirus signatures updated for best protection.",
        ]

    lines += [sep, "  END OF REPORT", sep]
    return "\n".join(lines)


def save_txt_report(
    scan_result: ScanResult,
    heuristic_hits: List[HeuristicHit],
    device_vendor: str = "Unknown",
    device_name: str = "Unknown",
    report_dir: str = DEFAULT_REPORT_DIR,
    all_files: Optional[List[str]] = None,
) -> str:
    """
    Auto-save a plain-text report and return the file path.

    The filename is based on the scan start time so that every scan
    produces a uniquely named file.

    Args:
        scan_result:    Completed ScanResult.
        heuristic_hits: Heuristic analysis hits.
        device_vendor:  USB vendor string.
        device_name:    USB product name.
        report_dir:     Directory to save the report in.
        all_files:      Full list of file paths on the USB for the complete listing.

    Returns:
        Absolute path to the saved .txt file.
    """
    _ensure_report_dir(report_dir)

    # Build filename from scan start time — ISO-like but filesystem-safe
    ts = datetime.fromtimestamp(scan_result.start_time).strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{ts}.txt"
    report_path = os.path.join(report_dir, filename)

    content = _format_txt_report(
        scan_result, heuristic_hits, device_vendor, device_name, all_files
    )

    try:
        with open(report_path, "w") as f:
            f.write(content)
        logger.info("Report saved: %s", report_path)
    except OSError as err:
        logger.error("Could not save report to %s: %s", report_path, err)

    return report_path


def save_json_report(
    scan_result: ScanResult,
    heuristic_hits: List[HeuristicHit],
    device_vendor: str = "Unknown",
    device_name: str = "Unknown",
    device_id: str = "",
    actions_taken: Optional[List[str]] = None,
    overall_severity: str = "NONE",
    dest_path: str = "",
) -> bool:
    """
    Save a JSON forensic report suitable for SIEM ingestion or archival.

    The JSON contains all structured scan data — useful for automated
    processing, incident response pipelines, or exporting evidence.

    Args:
        scan_result:      Completed ScanResult.
        heuristic_hits:   Heuristic analysis hits.
        device_vendor:    USB vendor string.
        device_name:      USB product name.
        device_id:        USB VID/PID identifier string.
        actions_taken:    List of automated protection actions performed.
        overall_severity: Highest severity level found across all threats.
        dest_path:        Full path for the output .json file.

    Returns:
        True on success, False on failure.
    """
    from datetime import datetime, timezone

    data = {
        "report_generated":  datetime.now(timezone.utc).isoformat(),
        "scan_started":      datetime.fromtimestamp(scan_result.start_time).isoformat(),
        "scan_duration_sec": round(scan_result.duration, 3),
        "device": {
            "node":    scan_result.device_node,
            "vendor":  device_vendor,
            "product": device_name,
            "id":      device_id,
            "mount":   scan_result.mount_point,
        },
        "summary": {
            "status":           "clean" if not scan_result.threats and not heuristic_hits else "infected",
            "overall_severity": overall_severity,
            "files_scanned":    scan_result.files_scanned,
            "infected_count":   len(scan_result.threats),
            "suspicious_count": len(heuristic_hits),
            "timed_out":        scan_result.timed_out,
        },
        "threats": [
            {
                "type":        "clamav",
                "file":        t.path,
                "threat_name": t.threat_name,
                "severity":    getattr(t, "severity", "CRITICAL"),
                "action":      t.action,
            }
            for t in scan_result.threats
        ],
        "suspicious_files": [
            {
                "type":     "heuristic",
                "file":     h.path,
                "reason":   h.reason,
                "rule":     h.rule,
                "severity": getattr(h, "severity", "MEDIUM"),
                "action":   h.action,
            }
            for h in heuristic_hits
        ],
        "actions_taken":  actions_taken or [],
        "error_message":  scan_result.error_message or None,
    }

    try:
        import json as _json
        with open(dest_path, "w") as f:
            _json.dump(data, f, indent=2)
        logger.info("JSON forensic report saved: %s", dest_path)
        return True
    except Exception as exc:
        logger.error("JSON report save failed: %s", exc)
        return False


def save_pdf_report(
    scan_result: ScanResult,
    heuristic_hits: List[HeuristicHit],
    dest_path: str,
    device_vendor: str = "Unknown",
    device_name: str = "Unknown",
) -> bool:
    """
    Render a formatted PDF report using ReportLab and save to dest_path.

    ReportLab is a third-party library (listed in requirements.txt).
    We use the high-level SimpleDocTemplate API which handles pagination
    automatically — suitable for reports of varying length.

    Args:
        scan_result:    Completed ScanResult.
        heuristic_hits: Heuristic hits list.
        dest_path:      Full path for the output .pdf file.
        device_vendor:  USB vendor string.
        device_name:    USB product name.

    Returns:
        True on success, False on failure.
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        )
        from reportlab.lib.units import cm
    except ImportError:
        logger.error("ReportLab is not installed; cannot generate PDF")
        return False

    styles = getSampleStyleSheet()

    # Custom styles matching the application's color palette
    title_style = ParagraphStyle(
        "ScanTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#1A237E"),
        fontSize=18,
    )
    heading_style = ParagraphStyle(
        "ScanHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#00E5FF"),
        fontSize=12,
    )
    body_style = styles["Normal"]

    story = []  # ReportLab 'flowables' list — content is added in order

    # Title block
    story.append(Paragraph("USB Malware Scanner [0116]", title_style))
    story.append(Paragraph("Scan Report", heading_style))
    story.append(Spacer(1, 0.4 * cm))

    now_iso = datetime.now(timezone.utc).isoformat()
    story.append(Paragraph(f"<b>Generated:</b> {now_iso}", body_style))
    story.append(Paragraph(f"<b>Duration:</b> {scan_result.duration:.2f}s", body_style))
    story.append(Spacer(1, 0.4 * cm))

    # Device info table
    story.append(Paragraph("Device Information", heading_style))
    device_data = [
        ["Device Node", scan_result.device_node],
        ["Vendor", device_vendor],
        ["Product", device_name],
        ["Mount Point", scan_result.mount_point],
    ]
    tbl = Table(device_data, colWidths=[5 * cm, 11 * cm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#263238")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ROWBACKGROUNDS", (1, 0), (-1, -1), [colors.white, colors.HexColor("#ECEFF1")]),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 0.4 * cm))

    # Summary counts
    story.append(Paragraph("Scan Summary", heading_style))
    story.append(Paragraph(f"Files scanned: <b>{scan_result.files_scanned}</b>", body_style))
    story.append(Paragraph(f"Infected (ClamAV): <b>{len(scan_result.threats)}</b>", body_style))
    story.append(Paragraph(f"Suspicious (Heuristic): <b>{len(heuristic_hits)}</b>", body_style))
    story.append(Spacer(1, 0.4 * cm))

    # Threats table
    if scan_result.threats:
        story.append(Paragraph("Infected Files", heading_style))
        threat_data = [["File Path", "Threat", "Action"]]
        for t in scan_result.threats:
            threat_data.append([t.path, t.threat_name, t.action])
        thr_tbl = Table(threat_data, colWidths=[8 * cm, 4 * cm, 4 * cm])
        thr_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D32F2F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#FFEBEE")]),
        ]))
        story.append(thr_tbl)
        story.append(Spacer(1, 0.4 * cm))

    # Heuristic hits table
    if heuristic_hits:
        story.append(Paragraph("Suspicious Files (Heuristic)", heading_style))
        heur_data = [["File Path", "Reason", "Action"]]
        for h in heuristic_hits:
            heur_data.append([h.path, h.reason, h.action])
        heur_tbl = Table(heur_data, colWidths=[8 * cm, 5 * cm, 3 * cm])
        heur_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#FFC107")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#FFF8E1")]),
        ]))
        story.append(heur_tbl)

    try:
        doc = SimpleDocTemplate(dest_path, pagesize=A4)
        doc.build(story)
        logger.info("PDF report saved: %s", dest_path)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("PDF generation failed: %s", exc)
        return False
