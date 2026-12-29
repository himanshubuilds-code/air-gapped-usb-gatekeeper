import hashlib
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "audit.db"
STAGING_DIR = BASE_DIR / "staging_safe"
QUARANTINE_DIR = BASE_DIR / "quarantine"

for d in (STAGING_DIR, QUARANTINE_DIR):
    d.mkdir(parents=True, exist_ok=True)

DANGEROUS_EXTS = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".sh", ".scr", ".dll"}

MAGIC_SIGNATURES = {
    ".pdf": b"%PDF",
    ".png": b"\x89PNG",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
    ".zip": b"PK\x03\x04",
    ".docx": b"PK\x03\x04",
    ".xlsx": b"PK\x03\x04",
}

# Offline signature rules (replaces yara-python with zero extra dependencies)
OFFLINE_SIGNATURES = [
    (
        "EICAR_Test_File",
        "Standard harmless antivirus test signature",
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ),
    ("Suspicious_Script_Cradle", "PowerShell download command", b"invoke-webrequest"),
    ("Suspicious_Script_Cradle", "Encoded PowerShell payload", b"powershell -enc"),
    ("Suspicious_Script_Cradle", "Linux wget download cradle", b"wget http"),
    ("Suspicious_Script_Cradle", "Linux curl download cradle", b"curl -s http"),
    ("Suspicious_Script_Cradle", "Bash reverse shell pattern", b"/bin/bash -i"),
]


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                status TEXT NOT NULL,
                reasons TEXT NOT NULL
            )
        """)
        conn.commit()


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def run_offline_signatures(file_path: Path) -> list[str]:
    findings = []
    with open(file_path, "rb") as f:
        raw_data = f.read()

    # Check Windows PE executable header (MZ)
    if raw_data.startswith(b"MZ"):
        findings.append("SIG Match [Disguised_PE_Executable]: Windows executable magic header (MZ)")

    lower_data = raw_data.lower()
    for rule_name, desc, pattern in OFFLINE_SIGNATURES:
        if pattern.lower() in lower_data:
            findings.append(f"SIG Match [{rule_name}]: {desc}")

    return findings


def scan_and_route(file_path: Path) -> dict:
    if not file_path.exists() or not file_path.is_file():
        return {}

    filename = file_path.name
    size_bytes = file_path.stat().st_size
    sha256 = compute_sha256(file_path)
    reasons = []

    # 1. Double-extension / dangerous extension check
    suffixes = [s.lower() for s in file_path.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_EXTS:
        reasons.append(f"Double/dangerous extension ({''.join(suffixes[-2:])})")
    elif suffixes and suffixes[-1] in DANGEROUS_EXTS:
        reasons.append(f"Blocked executable/script extension ({suffixes[-1]})")

    # 2. Magic-byte mismatch check
    ext = file_path.suffix.lower()
    if ext in MAGIC_SIGNATURES:
        with open(file_path, "rb") as f:
            header = f.read(8)
        if not header.startswith(MAGIC_SIGNATURES[ext]):
            reasons.append(f"Header mismatch: content does not match {ext} format")

    # 3. Offline signature scan
    reasons.extend(run_offline_signatures(file_path))

    # 4. Route file to safe staging or quarantine
    status = "QUARANTINED" if reasons else "APPROVED"
    dest_dir = QUARANTINE_DIR if status == "QUARANTINED" else STAGING_DIR
    dest_path = dest_dir / f"{sha256[:8]}_{filename}"
    shutil.move(str(file_path), str(dest_path))

    timestamp = datetime.now(timezone.utc).isoformat()
    reasons_text = " | ".join(reasons) if reasons else "Passed all offline integrity & signature checks"

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO scan_logs (timestamp, filename, sha256, size_bytes, status, reasons)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (timestamp, filename, sha256, size_bytes, status, reasons_text),
        )
        conn.commit()

    return {
        "timestamp": timestamp,
        "filename": filename,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "status": status,
        "reasons": reasons_text,
    }
def scan_usb_file_readonly(file_path: Path) -> dict:
    """Scans a file directly from a real USB drive without deleting the original."""
    if not file_path.exists() or not file_path.is_file():
        return {}

    filename = f"[USB:{file_path.drive.replace(':', '')}] {file_path.name}"
    size_bytes = file_path.stat().st_size
    sha256 = compute_sha256(file_path)
    reasons = []

    suffixes = [s.lower() for s in file_path.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_EXTS:
        reasons.append(f"Double/dangerous extension ({''.join(suffixes[-2:])})")
    elif suffixes and suffixes[-1] in DANGEROUS_EXTS:
        reasons.append(f"Blocked executable/script extension ({suffixes[-1]})")

    ext = file_path.suffix.lower()
    if ext in MAGIC_SIGNATURES:
        with open(file_path, "rb") as f:
            header = f.read(8)
        if not header.startswith(MAGIC_SIGNATURES[ext]):
            reasons.append(f"Header mismatch: content does not match {ext} format")

    reasons.extend(run_offline_signatures(file_path))

    status = "QUARANTINED" if reasons else "APPROVED"
    dest_dir = QUARANTINE_DIR if status == "QUARANTINED" else STAGING_DIR
    dest_path = dest_dir / f"{sha256[:8]}_{file_path.name}"

    try:
        shutil.copy2(str(file_path), str(dest_path))
    except Exception as e:
        reasons.append(f"Copy warning: {e}")

    timestamp = datetime.now(timezone.utc).isoformat()
    reasons_text = " | ".join(reasons) if reasons else "Passed all offline integrity & signature checks"

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """INSERT INTO scan_logs (timestamp, filename, sha256, size_bytes, status, reasons)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (timestamp, filename, sha256, size_bytes, status, reasons_text),
        )
        conn.commit()

    return {
        "timestamp": timestamp,
        "filename": filename,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "status": status,
        "reasons": reasons_text,
    }


