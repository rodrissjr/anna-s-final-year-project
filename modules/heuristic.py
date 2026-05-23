"""
heuristic.py — Comprehensive rule-based heuristic analysis for USB malware scanning.

ClamAV catches *known* malware via signatures.  Heuristics catch suspicious
files that have no signature yet — zero-day threats, novel droppers, and
intentionally obfuscated payloads, including files that hide their real
nature behind a misleading extension.

Rules implemented (in order of detection priority):
  1.  Dangerous extension     — broad set of executable/script extensions
  2.  Double-ext obfuscation  — e.g. photo.jpg.exe, invoice.pdf.sh
  3.  Binary magic in innocent file — ELF/PE header inside .txt, .jpg, etc.
  4.  Binary executable magic — ELF, PE, Mach-O detected in any file
  5.  Malicious string match  — download cradles, code injection APIs, reverse shells
  6.  Script obfuscation      — eval/exec + base64 blobs
  7.  High Shannon entropy    — encrypted or packed payload
  8.  Hidden file             — Unix dot-file (hidden from directory listings)
  9.  Autorun script          — autorun.inf (USB autorun attack vector)
  10. Setuid/setgid bits      — privilege escalation risk
"""

import math
import os
import re
import logging
from collections import Counter
from dataclasses import dataclass
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Extension sets ─────────────────────────────────────────────────────────────

# Extensions always considered suspicious on removable media
EXECUTABLE_EXTENSIONS = {
    # Windows executables and scripts
    ".exe", ".com", ".pif", ".scr", ".bat", ".cmd",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".msi", ".msp", ".msc", ".cpl", ".dll", ".sys",
    ".ps1", ".ps2", ".psm1", ".psd1", ".hta", ".lnk", ".reg",
    # Linux/Unix executables and scripts
    ".sh", ".elf", ".bin", ".run", ".deb", ".rpm", ".appimage",
    # Cross-platform scripts
    ".py", ".pl", ".rb", ".php", ".jar",
}

# Extensions that should never start with ELF or PE binary bytes —
# finding such headers inside these files is a strong masquerading indicator.
_INNOCENT_EXTENSIONS = {
    ".txt", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".flac",
    ".zip", ".rar", ".tar", ".gz", ".csv", ".xml",
    ".html", ".htm", ".css", ".json", ".md",
}

# ── Binary magic signatures ────────────────────────────────────────────────────

# Each tuple: (magic_bytes_prefix, human_description, short_type_id)
_MAGIC_SIGS: List[Tuple[bytes, str, str]] = [
    (b"\x7fELF",           "ELF executable (Linux/Unix)",   "elf"),
    (b"MZ",                "Windows PE/MZ executable",      "pe"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat binary (macOS)",     "macho"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary (macOS)",  "macho32"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary (macOS)",  "macho64"),
]

# ── Malicious string signatures ────────────────────────────────────────────────

# Searched (case-insensitively) in the first 8 KB of every file.
# Each tuple: (bytes_pattern, human_reason, unique_rule_id)
_MALICIOUS_STRINGS: List[Tuple[bytes, str, str]] = [
    # Download cradles ──────────────────────────────────────────────────────────
    (b"wget ",                 "Download cradle: wget",                    "ms_wget"),
    (b"curl ",                 "Download cradle: curl",                    "ms_curl"),
    (b"Invoke-WebRequest",     "PowerShell download cradle (IWR)",         "ms_iwr"),
    (b"DownloadFile(",         "Download cradle: DownloadFile",            "ms_dlfile"),
    (b"DownloadString(",       "Download cradle: DownloadString",          "ms_dlstr"),
    (b"bitsadmin ",            "Download cradle: bitsadmin",               "ms_bits"),
    (b"certutil -decode",      "Decode-and-run: certutil -decode",         "ms_certutil"),
    # Code injection APIs (Windows) ─────────────────────────────────────────────
    (b"CreateRemoteThread",    "Code injection: CreateRemoteThread",       "ms_crt"),
    (b"VirtualAllocEx",        "Code injection: VirtualAllocEx",           "ms_vae"),
    (b"WriteProcessMemory",    "Code injection: WriteProcessMemory",       "ms_wpm"),
    (b"NtCreateThreadEx",      "Code injection: NtCreateThreadEx",         "ms_ncte"),
    (b"SetWindowsHookEx",      "Keylogger API: SetWindowsHookEx",          "ms_hook"),
    (b"VirtualProtect",        "Memory permission change: VirtualProtect", "ms_vp"),
    (b"OpenProcess",           "Remote process access: OpenProcess",       "ms_op"),
    # Shell spawning ────────────────────────────────────────────────────────────
    (b"/bin/sh",               "Shell spawn string: /bin/sh",             "ms_binsh"),
    (b"/bin/bash",             "Shell spawn string: /bin/bash",           "ms_binbash"),
    (b"cmd.exe",               "Windows shell reference: cmd.exe",        "ms_cmdexe"),
    (b"powershell -enc",       "Encoded PowerShell execution (-enc)",     "ms_psenc"),
    (b"powershell -e ",        "Encoded PowerShell execution (-e)",       "ms_pse"),
    (b"powershell.exe -nop",   "PowerShell execution bypass (-nop)",      "ms_psnop"),
    # Reverse shell patterns ────────────────────────────────────────────────────
    (b"bash -i",               "Interactive bash (reverse shell pattern)", "ms_bashi"),
    (b"python -c",             "Python one-liner (reverse shell pattern)", "ms_pyc"),
    (b"python3 -c",            "Python3 one-liner (reverse shell pattern)","ms_py3c"),
    (b"/dev/tcp/",             "Bash TCP redirect (reverse shell)",        "ms_devtcp"),
    (b"socket.connect(",       "Raw socket connection (reverse shell)",    "ms_sockconn"),
    (b"PAYLOAD:",              "Embedded payload marker",                  "ms_payload"),
    # Persistence ───────────────────────────────────────────────────────────────
    (b"crontab -",             "Persistence: crontab modification",       "ms_crontab"),
    (b"CurrentVersion\\Run",   "Persistence: Windows Registry Run key",   "ms_regrun"),
    (b"systemctl enable",      "Persistence: systemd unit enable",        "ms_systemctl"),
    # Privilege escalation ──────────────────────────────────────────────────────
    (b"chmod +s ",             "Privilege escalation: setuid bit",        "ms_chmodsuid"),
    (b"sudo -s",               "Privilege escalation: sudo shell",        "ms_sudos"),
    (b"su -c",                 "Privilege escalation: su -c",             "ms_suc"),
    # Script obfuscation ────────────────────────────────────────────────────────
    (b"eval(base64_decode",    "PHP obfuscation: eval(base64_decode)",    "ms_phpb64"),
    (b"exec(base64.b64decode", "Python obfuscation: exec+base64",         "ms_pyb64"),
    (b"IEX(",                  "PowerShell obfuscation: IEX shorthand",   "ms_iex"),
    (b"Invoke-Expression",     "PowerShell obfuscation: Invoke-Expression","ms_invexpr"),
    (b"FromBase64String",      ".NET obfuscation: FromBase64String",      "ms_fromb64"),
]

# ── Pattern thresholds ─────────────────────────────────────────────────────────

_HIGH_ENTROPY_THRESHOLD = 7.2      # bits/byte (theoretical max = 8.0)
_ENTROPY_MIN_FILE_BYTES = 1024     # skip entropy check on files smaller than this
_CONTENT_READ_BYTES     = 8192     # bytes read for string / pattern checks

# Base64 blob: 100+ consecutive base64 characters — usually an encoded payload
_BASE64_BLOB_RE = re.compile(rb"[A-Za-z0-9+/]{100,}={0,2}")

# Double-extension: innocent inner part, executable outer part
_DOUBLE_EXT_RE = re.compile(
    r".+\.(pdf|jpe?g|png|gif|bmp|docx?|xlsx?|pptx?|txt|mp[34]|avi|mkv|csv|wav)\."
    r"(exe|com|bat|cmd|vbs|vbe|js|jse|ps1|sh|elf|bin|hta|scr|pif|py|pl|php|rb|jar)$",
    re.IGNORECASE,
)


# ── Data class ─────────────────────────────────────────────────────────────────

@dataclass
class HeuristicHit:
    """One suspicious finding: a file that triggered at least one heuristic rule."""
    path:     str          # Absolute path to the suspicious file
    reason:   str          # Human-readable explanation
    rule:     str          # Machine-readable rule identifier
    severity: str = "MEDIUM"  # LOW | MEDIUM | HIGH | CRITICAL
    action:   str = "pending"  # quarantined | skipped | error


# Severity assigned per rule — used when creating HeuristicHit objects
_RULE_SEVERITY: dict = {
    # Structural obfuscation
    "autorun_inf":    "HIGH",
    "double_extension": "HIGH",
    "dangerous_ext":  "MEDIUM",
    # Binary magic
    "magic_elf":      "HIGH",
    "magic_pe":       "HIGH",
    "magic_macho":    "HIGH",
    "magic_macho32":  "HIGH",
    "magic_macho64":  "HIGH",
    "magic_mismatch": "HIGH",
    # Download cradles
    "ms_wget":        "MEDIUM",
    "ms_curl":        "MEDIUM",
    "ms_iwr":         "MEDIUM",
    "ms_dlfile":      "MEDIUM",
    "ms_dlstr":       "MEDIUM",
    "ms_bits":        "MEDIUM",
    "ms_certutil":    "MEDIUM",
    # Code injection APIs — highest risk
    "ms_crt":         "CRITICAL",
    "ms_vae":         "CRITICAL",
    "ms_wpm":         "CRITICAL",
    "ms_ncte":        "CRITICAL",
    "ms_hook":        "CRITICAL",
    "ms_payload":     "CRITICAL",
    # Shell / execution
    "ms_vp":          "HIGH",
    "ms_op":          "HIGH",
    "ms_binsh":       "HIGH",
    "ms_binbash":     "HIGH",
    "ms_cmdexe":      "HIGH",
    "ms_psenc":       "HIGH",
    "ms_pse":         "HIGH",
    "ms_psnop":       "HIGH",
    # Reverse shells
    "ms_bashi":       "HIGH",
    "ms_pyc":         "HIGH",
    "ms_py3c":        "HIGH",
    "ms_devtcp":      "HIGH",
    "ms_sockconn":    "MEDIUM",
    # Persistence
    "ms_crontab":     "HIGH",
    "ms_regrun":      "HIGH",
    "ms_systemctl":   "MEDIUM",
    # Privilege escalation
    "ms_chmodsuid":   "HIGH",
    "ms_sudos":       "MEDIUM",
    "ms_suc":         "MEDIUM",
    # Obfuscation
    "ms_phpb64":      "HIGH",
    "ms_pyb64":       "HIGH",
    "ms_iex":         "HIGH",
    "ms_invexpr":     "HIGH",
    "ms_fromb64":     "HIGH",
    "base64_blob":    "MEDIUM",
    # Entropy / permissions
    "high_entropy":   "MEDIUM",
    "hidden_file":    "LOW",
    "setuid":         "MEDIUM",
    "setgid":         "MEDIUM",
}


# ── Internal helpers ───────────────────────────────────────────────────────────

def _read_bytes(path: str, n: int = _CONTENT_READ_BYTES) -> bytes:
    """Read up to n bytes from a file; return empty bytes on any error."""
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except (OSError, PermissionError):
        return b""


def _detect_magic(header: bytes) -> Optional[Tuple[str, str]]:
    """
    Check whether header starts with a known binary magic sequence.

    Returns:
        (description, type_id) tuple if matched, otherwise None.
    """
    for magic, desc, tid in _MAGIC_SIGS:
        if header[: len(magic)] == magic:
            return desc, tid
    return None


def _shannon_entropy(path: str) -> float:
    """
    Compute Shannon entropy of a file's full content.

    Returns:
        Entropy in bits per byte (0.0 – 8.0), or 0.0 on read error or tiny file.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except (OSError, PermissionError):
        return 0.0
    size = len(data)
    if size < _ENTROPY_MIN_FILE_BYTES:
        return 0.0
    counts = Counter(data)
    return -sum((c / size) * math.log2(c / size) for c in counts.values())


# ── Public API ─────────────────────────────────────────────────────────────────

def list_all_files(directory: str) -> List[str]:
    """
    Return a sorted list of all regular file paths under directory.

    Used by the reporter to build the complete file listing section.

    Args:
        directory: Root path to walk (typically the USB mount point).

    Returns:
        Sorted list of absolute file paths.
    """
    result: List[str] = []
    try:
        for dirpath, _, filenames in os.walk(directory, followlinks=False):
            for name in filenames:
                result.append(os.path.join(dirpath, name))
    except OSError as exc:
        logger.error("Cannot list files in %s: %s", directory, exc)
    return sorted(result)


def analyse_directory(directory: str) -> List[HeuristicHit]:
    """
    Walk directory recursively and apply all heuristic rules to every file.

    Symbolic links are not followed to prevent traversal loops.

    Args:
        directory: Absolute path to the USB mount point.

    Returns:
        List of HeuristicHit objects — one entry per (file, rule) match.
        An empty list means nothing suspicious was found.
    """
    real_dir = os.path.realpath(directory)
    if not os.path.isdir(real_dir):
        logger.error("Heuristic analysis called on non-existent path: %s", real_dir)
        return []

    hits: List[HeuristicHit] = []

    for dirpath, _dirnames, filenames in os.walk(real_dir, followlinks=False):
        for filename in filenames:
            full_path = os.path.join(dirpath, filename)
            hits.extend(_check_file(full_path, filename))

    logger.info(
        "Heuristic analysis complete: %d suspicious finding(s) in %s",
        len(hits), real_dir,
    )
    return hits


def _check_file(full_path: str, filename: str) -> List[HeuristicHit]:
    """
    Apply all heuristic rules to a single file.

    Returns one HeuristicHit per triggered rule (a file can trigger many).
    """
    hits: List[HeuristicHit] = []
    fired_rules: set = set()   # prevent identical rule_id appearing twice for same file

    def _add(reason: str, rule: str) -> None:
        if rule not in fired_rules:
            severity = _RULE_SEVERITY.get(rule, "MEDIUM")
            hits.append(HeuristicHit(
                path=full_path, reason=reason, rule=rule, severity=severity,
            ))
            fired_rules.add(rule)
            logger.debug("Heuristic '%s' [%s] fired on %s", rule, severity, full_path)

    _, ext = os.path.splitext(filename)
    ext_lower = ext.lower()
    name_lower = filename.lower()

    # ── Rule 9: autorun.inf ────────────────────────────────────────────────────
    if name_lower == "autorun.inf":
        _add("Autorun script — USB autorun attack vector", "autorun_inf")

    # ── Rule 2: double-extension obfuscation ───────────────────────────────────
    # Must check before Rule 1 to give the more specific reason.
    double_ext_match = _DOUBLE_EXT_RE.match(filename)
    if double_ext_match:
        _add(
            f"Double-extension obfuscation: '{filename}' "
            f"(looks like {double_ext_match.group(1)}, executes as {double_ext_match.group(2)})",
            "double_extension",
        )

    # ── Rule 1: dangerous extension ───────────────────────────────────────────
    if ext_lower in EXECUTABLE_EXTENSIONS:
        _add(f"Executable/script file extension: '{ext_lower}'", "dangerous_ext")

    # ── Rule 8: hidden file ────────────────────────────────────────────────────
    if filename.startswith(".") and filename not in (".", ".."):
        _add(f"Hidden file: '{filename}' (starts with '.')", "hidden_file")

    # ── Rules that require reading file content ────────────────────────────────
    header = _read_bytes(full_path, _CONTENT_READ_BYTES)
    if not header:
        return hits   # unreadable file — skip content checks

    header_lower = header.lower()
    magic = _detect_magic(header)

    # ── Rule 4: binary executable magic bytes ─────────────────────────────────
    if magic:
        desc, tid = magic
        _add(f"Binary executable header detected: {desc}", f"magic_{tid}")

    # ── Rule 3: executable hidden inside innocent-looking file ────────────────
    if magic and ext_lower in _INNOCENT_EXTENSIONS:
        desc, _ = magic
        _add(
            f"File masquerading as '{ext_lower}' — contains {desc}",
            "magic_mismatch",
        )

    # ── Rule 5: malicious string signatures ───────────────────────────────────
    for pattern, reason, rule_id in _MALICIOUS_STRINGS:
        if pattern.lower() in header_lower:
            _add(reason, rule_id)

    # ── Rule 6: script obfuscation — base64 encoded blob ─────────────────────
    if _BASE64_BLOB_RE.search(header):
        _add(
            "Suspicious: large base64-encoded blob (possible encoded payload)",
            "base64_blob",
        )

    # ── Rule 7: high Shannon entropy ──────────────────────────────────────────
    entropy = _shannon_entropy(full_path)
    if entropy >= _HIGH_ENTROPY_THRESHOLD:
        _add(
            f"High entropy ({entropy:.2f} bits/byte) — file is likely "
            f"encrypted or packed (common in obfuscated malware)",
            "high_entropy",
        )

    # ── Rule 10: setuid / setgid permission bits ──────────────────────────────
    try:
        mode = os.stat(full_path).st_mode
        if mode & 0o4000:
            _add("Setuid bit set — privilege escalation risk", "setuid")
        if mode & 0o2000:
            _add("Setgid bit set — privilege escalation risk", "setgid")
    except OSError:
        pass

    return hits
