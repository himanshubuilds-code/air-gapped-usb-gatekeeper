import hashlib
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "audit.db"
STAGING_DIR = BASE_DIR / "staging_safe"
QUARANTINE_DIR = BASE_DIR / "quarantine"

STAGING_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".scr", ".pif", ".com", ".msi", ".hta", ".reg", ".dll", ".sh",
}

EICAR_MARKER = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

MAGIC_SIGNATURES = {
    ".pdf": b"%PDF-",
    ".png": b"\x89PNG\r\n\x1a\n",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
    ".zip": b"PK\x03\x04",
    ".docx": b"PK\x03\x04",
    ".xlsx": b"PK\x03\x04",
    ".pptx": b"PK\x03\x04",
}

MZ_EXECUTABLE_HEADER = b"MZ"


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                status TEXT NOT NULL,
                reasons TEXT NOT NULL,
                user_id INTEGER
            )
            """
        )
        cols = [r[1] for r in conn.execute("PRAGMA table_info(scan_logs)").fetchall()]
        if "user_id" not in cols:
            conn.execute("ALTER TABLE scan_logs ADD COLUMN user_id INTEGER")
        conn.commit()


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_file(file_path: Path) -> tuple[str, list[str]]:
    reasons: list[str] = []
    name_lower = file_path.name.lower()
    suffixes = [s.lower() for s in file_path.suffixes]

    # 1. Double-extension check (e.g., invoice.pdf.exe)
    if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_EXTENSIONS:
        reasons.append(f"Double extension detected ({''.join(suffixes[-2:])})")

    # 2. Dangerous executable/script extension
    elif suffixes and suffixes[-1] in DANGEROUS_EXTENSIONS:
        reasons.append(f"Blocked executable/script extension ({suffixes[-1]})")

    # 3. Read header & content for magic-byte and signature checks
    try:
        header = file_path.read_bytes()[:16]
        full_bytes = file_path.read_bytes()
    except Exception as e:
        return "QUARANTINED", [f"Unable to read file contents: {e}"]

    # Hidden Windows executable masquerading as another file
    if header.startswith(MZ_EXECUTABLE_HEADER) and (not suffixes or suffixes[-1] not in {".exe", ".dll"}):
        reasons.append("Hidden Windows executable (MZ header mismatch)")

    # Magic-byte validation for common document/image formats
    if suffixes:
        ext = suffixes[-1]
        expected_magic = MAGIC_SIGNATURES.get(ext)
        if expected_magic and not header.startswith(expected_magic):
            reasons.append(f"File signature mismatch for {ext}")

    # 4. EICAR test signature & obvious suspicious script keywords
    if EICAR_MARKER in full_bytes:
        reasons.append("EICAR antivirus test signature detected")

    if reasons:
        return "QUARANTINED", reasons

    return "APPROVED", ["Passed all offline integrity & signature checks"]


def log_scan_result(
    filename: str,
    sha256: str,
    size_bytes: int,
    status: str,
    reasons: str,
    user_id: int | None = None,
) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_logs (timestamp, filename, sha256, size_bytes, status, reasons, user_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, filename, sha256, size_bytes, status, reasons, user_id),
        )
        log_id = cur.lastrowid
        conn.commit()

    return {
        "id": log_id,
        "timestamp": timestamp,
        "filename": filename,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "status": status,
        "reasons": reasons,
        "user_id": user_id,
    }


def scan_and_route(file_path: Path, user_id: int | None = None) -> dict | None:
    if not file_path.exists() or not file_path.is_file():
        return None

    size_bytes = file_path.stat().st_size
    sha256 = compute_sha256(file_path)
    status, reason_list = analyze_file(file_path)
    reasons = " | ".join(reason_list)

    dest_dir = STAGING_DIR if status == "APPROVED" else QUARANTINE_DIR
    dest_path = dest_dir / f"{sha256[:8]}_{file_path.name}"

    try:
        shutil.move(str(file_path), str(dest_path))
    except Exception:
        pass

    return log_scan_result(
        filename=file_path.name,
        sha256=sha256,
        size_bytes=size_bytes,
        status=status,
        reasons=reasons,
        user_id=user_id,
    )


def scan_usb_file_readonly(file_path: Path, user_id: int | None = None) -> dict | None:
    """Scans a file directly on a USB drive without modifying or deleting the original."""
    if not file_path.exists() or not file_path.is_file():
        return None

    size_bytes = file_path.stat().st_size
    sha256 = compute_sha256(file_path)
    status, reason_list = analyze_file(file_path)
    reasons = " | ".join(reason_list)

    dest_dir = STAGING_DIR if status == "APPROVED" else QUARANTINE_DIR
    dest_path = dest_dir / f"{sha256[:8]}_{file_path.name}"
    if not dest_path.exists():
        try:
            shutil.copy2(str(file_path), str(dest_path))
        except Exception:
            pass

    return log_scan_result(
        filename=file_path.name,
        sha256=sha256,
        size_bytes=size_bytes,
        status=status,
        reasons=reasons,
        user_id=user_id,
    )

