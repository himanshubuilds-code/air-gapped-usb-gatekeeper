import asyncio
import csv
import hashlib
import hmac
import io
import secrets
import shutil
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import (
    Depends,
    FastAPI,
    File,
    Header,
    HTTPException,
    Query,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from db import execute, execute_insert, fetch_all, fetch_one, init_db
from scanner import (
    QUARANTINE_DIR,
    STAGING_DIR,
    scan_and_route,
    scan_usb_file_readonly,
)
from usb_monitor import USBMonitorThread

WATCH_DIR = Path(__file__).parent / "mock_usb_in"
WATCH_DIR.mkdir(parents=True, exist_ok=True)

active_connections: list[WebSocket] = []
loop: asyncio.AbstractEventLoop | None = None


class AuthPayload(BaseModel):
    username: str
    password: str


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000
    )
    return dk.hex(), salt


def verify_password(password: str, expected_hash: str, salt: str) -> bool:
    actual_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(actual_hash, expected_hash)


def create_session(user_id: int, username: str) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc).isoformat()
    execute(
        "INSERT INTO sessions (token, user_id, username, created_at) VALUES (?, ?, ?, ?)",
        (token, user_id, username, now),
    )
    return token


def get_user_by_token(token: str) -> dict | None:
    row = fetch_one("SELECT user_id, username FROM sessions WHERE token = ?", (token,))
    if not row:
        return None
    return {"id": row["user_id"], "username": row["username"]}


def get_current_user(authorization: str | None = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    user = get_user_by_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return user


class USBDropHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        self._process(Path(event.src_path))

    def on_modified(self, event):
        if event.is_directory:
            return
        self._process(Path(event.src_path))

    def _process(self, file_path: Path):
        if not file_path.exists() or not file_path.is_file():
            return
        time.sleep(0.3)
        if not file_path.exists():
            return
        result = scan_and_route(file_path)
        if result and loop:
            asyncio.run_coroutine_threadsafe(broadcast_event(result), loop)


async def broadcast_event(data: dict):
    for ws in list(active_connections):
        try:
            await ws.send_json(data)
        except Exception:
            if ws in active_connections:
                active_connections.remove(ws)


def handle_usb_inserted(drive_path: Path):
    """Scans files (including subfolders) on a newly plugged-in USB drive."""
    print(f"[USB MONITOR] Starting scan on {drive_path}...")
    found = 0
    try:
        for item in drive_path.rglob("*"):
            if item.is_file() and not item.name.startswith("."):
                if "System Volume Information" in item.parts or "$RECYCLE.BIN" in item.parts:
                    continue
                if item.stat().st_size > 25 * 1024 * 1024:
                    print(f"[USB MONITOR] Skipped (>25MB): {item.name}")
                    continue

                print(f"[USB MONITOR] Scanning: {item}")
                result = scan_usb_file_readonly(item)
                found += 1
                if result and loop:
                    asyncio.run_coroutine_threadsafe(broadcast_event(result), loop)

        print(f"[USB MONITOR] Finished scanning {drive_path}. Total files scanned: {found}")
    except Exception as e:
        print(f"[USB MONITOR] Error scanning {drive_path}: {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global loop
    loop = asyncio.get_running_loop()
    init_db()

    observer = Observer()
    observer.schedule(USBDropHandler(), str(WATCH_DIR), recursive=False)
    observer.start()

    usb_monitor = None
    try:
        if sys.platform == "win32":
            usb_monitor = USBMonitorThread(on_drive_inserted=handle_usb_inserted)
            usb_monitor.start()
        else:
            print("[USB MONITOR] Skipping hardware polling on non-Windows host.")
    except Exception as e:
        print(f"[USB MONITOR] Disabled: {e}")

    yield

    if usb_monitor:
        usb_monitor.stop()
    observer.stop()
    observer.join()


app = FastAPI(title="Air-Gapped USB Gatekeeper", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def find_quarantined_file(sha256: str) -> Path | None:
    prefix = f"{sha256[:8]}_"
    for f in QUARANTINE_DIR.iterdir():
        if f.is_file() and f.name.startswith(prefix):
            return f
    return None


# ---------------- AUTH ENDPOINTS ----------------


@app.post("/api/auth/register")
def register(payload: AuthPayload):
    username = payload.username.strip()
    if len(username) < 3 or len(payload.password) < 4:
        raise HTTPException(
            status_code=400,
            detail="Username must be at least 3 characters and password at least 4 characters.",
        )

    existing = fetch_one(
        "SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username,)
    )
    if existing:
        raise HTTPException(status_code=409, detail="Username is already taken.")

    pw_hash, salt = hash_password(payload.password)
    now = datetime.now(timezone.utc).isoformat()
    user_id = execute_insert(
        "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?)",
        (username, pw_hash, salt, now),
    )

    token = create_session(user_id, username)
    user = {"id": user_id, "username": username}
    return {"token": token, "user": user}


@app.post("/api/auth/login")
def login(payload: AuthPayload):
    username = payload.username.strip()
    row = fetch_one(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username,)
    )

    if not row or not verify_password(payload.password, row["password_hash"], row["salt"]):
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = create_session(row["id"], row["username"])
    user = {"id": row["id"], "username": row["username"]}
    return {"token": token, "user": user}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        execute("DELETE FROM sessions WHERE token = ?", (token,))
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: dict = Depends(get_current_user)):
    return user


# ---------------- USER-SCOPED + HARDWARE USB LOGS ----------------


@app.get("/api/logs")
def get_logs(user: dict = Depends(get_current_user)):
    return fetch_all(
        "SELECT * FROM scan_logs WHERE user_id = ? OR user_id IS NULL ORDER BY id DESC LIMIT 100",
        (user["id"],),
    )


@app.get("/api/stats")
def get_stats(user: dict = Depends(get_current_user)):
    total = fetch_one(
        "SELECT COUNT(*) AS cnt FROM scan_logs WHERE user_id = ? OR user_id IS NULL",
        (user["id"],),
    )
    approved = fetch_one(
        "SELECT COUNT(*) AS cnt FROM scan_logs WHERE (user_id = ? OR user_id IS NULL) AND status = 'APPROVED'",
        (user["id"],),
    )
    quarantined = fetch_one(
        "SELECT COUNT(*) AS cnt FROM scan_logs WHERE (user_id = ? OR user_id IS NULL) AND status = 'QUARANTINED'",
        (user["id"],),
    )
    return {
        "total": total["cnt"] if total else 0,
        "approved": approved["cnt"] if approved else 0,
        "quarantined": quarantined["cnt"] if quarantined else 0,
    }


@app.get("/api/export/csv")
def export_audit_csv(token: str = Query(...)):
    user = get_user_by_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    rows = fetch_all(
        "SELECT id, timestamp, filename, sha256, size_bytes, status, reasons "
        "FROM scan_logs WHERE user_id = ? OR user_id IS NULL ORDER BY id DESC",
        (user["id"],),
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["ID", "Timestamp (UTC)", "Filename", "SHA-256", "Size (Bytes)", "Status", "Reasons"]
    )
    for r in rows:
        writer.writerow(
            [
                r["id"],
                r["timestamp"],
                r["filename"],
                r["sha256"],
                r["size_bytes"],
                r["status"],
                r["reasons"],
            ]
        )

    output.seek(0)
    filename = f"usb_audit_{user['username']}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/scan/upload")
async def upload_and_scan(
    file: UploadFile = File(...),
    user: dict = Depends(get_current_user),
):
    safe_name = Path(file.filename or "uploaded_file").name
    temp_path = WATCH_DIR / f"u{user['id']}_{safe_name}"

    content = await file.read()
    temp_path.write_bytes(content)

    result = scan_and_route(temp_path, user_id=user["id"])
    if not result:
        raise HTTPException(status_code=500, detail="File scan failed")

    execute(
        "UPDATE scan_logs SET filename = ? WHERE id = ?",
        (safe_name, result["id"]),
    )
    updated = fetch_one("SELECT * FROM scan_logs WHERE id = ?", (result["id"],))
    if not updated:
        raise HTTPException(status_code=500, detail="Failed to retrieve scan record")

    await broadcast_event(updated)
    return updated


@app.get("/api/quarantine")
def list_quarantined_files(
    q: str = Query(default=""),
    user: dict = Depends(get_current_user),
):
    rows = fetch_all(
        "SELECT * FROM scan_logs WHERE (user_id = ? OR user_id IS NULL) AND status = 'QUARANTINED' ORDER BY id DESC",
        (user["id"],),
    )
    term = q.strip().lower()
    results = []
    for r in rows:
        if term and not (
            term in r["filename"].lower()
            or term in r["sha256"].lower()
            or term in r["reasons"].lower()
        ):
            continue
        q_file = find_quarantined_file(r["sha256"])
        item = dict(r)
        item["file_present"] = bool(q_file and q_file.exists())
        item["quarantine_name"] = q_file.name if (q_file and q_file.exists()) else None
        results.append(item)
    return results


@app.get("/api/quarantine/{log_id}/inspect")
def inspect_quarantined_file(log_id: int, user: dict = Depends(get_current_user)):
    row = fetch_one(
        "SELECT * FROM scan_logs WHERE id = ? AND (user_id = ? OR user_id IS NULL)",
        (log_id, user["id"]),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Quarantine record not found")

    q_file = find_quarantined_file(row["sha256"])
    if not q_file or not q_file.exists():
        return {
            "id": row["id"],
            "filename": row["filename"],
            "sha256": row["sha256"],
            "reasons": row["reasons"],
            "file_present": False,
            "hex_preview": "",
            "ascii_preview": "(Physical file no longer in quarantine folder)",
        }

    raw = q_file.read_bytes()[:256]
    hex_preview = " ".join(f"{b:02X}" for b in raw)
    ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw)

    return {
        "id": row["id"],
        "filename": row["filename"],
        "sha256": row["sha256"],
        "reasons": row["reasons"],
        "file_present": True,
        "quarantine_name": q_file.name,
        "hex_preview": hex_preview,
        "ascii_preview": ascii_preview,
    }


@app.post("/api/quarantine/{log_id}/release")
def release_quarantined_file(log_id: int, user: dict = Depends(get_current_user)):
    row = fetch_one(
        "SELECT * FROM scan_logs WHERE id = ? AND (user_id = ? OR user_id IS NULL)",
        (log_id, user["id"]),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Log entry not found")

    q_file = find_quarantined_file(row["sha256"])
    if q_file and q_file.exists():
        shutil.move(str(q_file), str(STAGING_DIR / q_file.name))

    new_reason = f"{row['reasons']} | Released to staging_safe by {user['username']}"
    execute(
        "UPDATE scan_logs SET status = 'APPROVED', reasons = ? WHERE id = ?",
        (new_reason, log_id),
    )
    return fetch_one("SELECT * FROM scan_logs WHERE id = ?", (log_id,))


@app.delete("/api/quarantine/{log_id}")
def delete_quarantined_file(log_id: int, user: dict = Depends(get_current_user)):
    row = fetch_one(
        "SELECT * FROM scan_logs WHERE id = ? AND (user_id = ? OR user_id IS NULL)",
        (log_id, user["id"]),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Log entry not found")

    q_file = find_quarantined_file(row["sha256"])
    if q_file and q_file.exists():
        q_file.unlink()

    new_reason = f"{row['reasons']} | Quarantined copy permanently deleted"
    execute(
        "UPDATE scan_logs SET status = 'DELETED', reasons = ? WHERE id = ?",
        (new_reason, log_id),
    )
    return fetch_one("SELECT * FROM scan_logs WHERE id = ?", (log_id,))


@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in active_connections:
            active_connections.remove(websocket)








