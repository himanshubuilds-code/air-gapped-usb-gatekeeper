import asyncio
import csv
import hashlib
import hmac
import io
import os
import secrets
import shutil
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from scanner import (
    DB_PATH,
    QUARANTINE_DIR,
    STAGING_DIR,
    init_db,
    scan_and_route,
    scan_usb_file_readonly,
)
from usb_monitor import USBMonitorThread

WATCH_DIR = Path(__file__).parent / "mock_usb_in"
WATCH_DIR.mkdir(parents=True, exist_ok=True)

# In-memory token store: token -> {"id": int, "username": str}
sessions: dict[str, dict] = {}
active_connections: list[WebSocket] = []
loop: asyncio.AbstractEventLoop | None = None


class AuthPayload(BaseModel):
    username: str
    password: str


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return dk.hex(), salt


def verify_password(password: str, expected_hash: str, salt: str) -> bool:
    actual_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(actual_hash, expected_hash)


def get_current_user(authorization: str | None = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    user = sessions.get(token)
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
    """Scans top-level files on a newly plugged-in USB drive."""
    try:
        for item in drive_path.iterdir():
            if item.is_file() and not item.name.startswith("."):
                if item.stat().st_size > 25 * 1024 * 1024:
                    continue
                result = scan_usb_file_readonly(item)
                if result and loop:
                    asyncio.run_coroutine_threadsafe(broadcast_event(result), loop)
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
    username = payload.username.strip().lower()
    if len(username) < 3 or len(payload.password) < 4:
        raise HTTPException(
            status_code=400,
            detail="Username must be at least 3 characters and password at least 4 characters.",
        )

    pw_hash, salt = hash_password(payload.password)
    now = datetime.now(timezone.utc).isoformat()
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?)",
                (username, pw_hash, salt, now),
            )
            user_id = cur.lastrowid
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username is already taken.")

    token = secrets.token_urlsafe(32)
    user = {"id": user_id, "username": username}
    sessions[token] = user
    return {"token": token, "user": user}


@app.post("/api/auth/login")
def login(payload: AuthPayload):
    username = payload.username.strip().lower()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if not row or not verify_password(payload.password, row["password_hash"], row["salt"]):
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = secrets.token_urlsafe(32)
    user = {"id": row["id"], "username": row["username"]}
    sessions[token] = user
    return {"token": token, "user": user}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        sessions.pop(token, None)
    return {"ok": True}


@app.get("/api/auth/me")
def me(user: dict = Depends(get_current_user)):
    return user


# ---------------- USER-SCOPED LOGS & ACTIONS ----------------

@app.get("/api/logs")
def get_logs(user: dict = Depends(get_current_user)):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scan_logs WHERE user_id = ? ORDER BY id DESC LIMIT 100",
            (user["id"],),
        ).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/stats")
def get_stats(user: dict = Depends(get_current_user)):
    with sqlite3.connect(DB_PATH) as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM scan_logs WHERE user_id = ?", (user["id"],)
        ).fetchone()[0]
        approved = conn.execute(
            "SELECT COUNT(*) FROM scan_logs WHERE user_id = ? AND status = 'APPROVED'",
            (user["id"],),
        ).fetchone()[0]
        quarantined = conn.execute(
            "SELECT COUNT(*) FROM scan_logs WHERE user_id = ? AND status = 'QUARANTINED'",
            (user["id"],),
        ).fetchone()[0]
    return {"total": total, "approved": approved, "quarantined": quarantined}


@app.get("/api/export/csv")
def export_audit_csv(token: str = Query(...)):
    user = sessions.get(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, timestamp, filename, sha256, size_bytes, status, reasons FROM scan_logs WHERE user_id = ? ORDER BY id DESC",
            (user["id"],),
        ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["ID", "Timestamp (UTC)", "Filename", "SHA-256", "Size (Bytes)", "Status", "Reasons"]
    )
    for r in rows:
        writer.writerow(
            [r["id"], r["timestamp"], r["filename"], r["sha256"], r["size_bytes"], r["status"], r["reasons"]]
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

    result = scan_and_route(temp_path)
    if not result:
        raise HTTPException(status_code=500, detail="File scan failed")

    # Tag the latest inserted row with this user's ID and clean filename
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            UPDATE scan_logs
            SET user_id = ?, filename = ?
            WHERE id = (SELECT MAX(id) FROM scan_logs)
            """,
            (user["id"], safe_name),
        )
        conn.commit()
        conn.row_factory = sqlite3.Row
        updated = dict(
            conn.execute("SELECT * FROM scan_logs WHERE id = (SELECT MAX(id) FROM scan_logs)").fetchone()
        )

    await broadcast_event(updated)
    return updated


@app.post("/api/quarantine/{log_id}/release")
def release_quarantined_file(log_id: int, user: dict = Depends(get_current_user)):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM scan_logs WHERE id = ? AND user_id = ?", (log_id, user["id"])
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Log entry not found")

        q_file = find_quarantined_file(row["sha256"])
        if q_file and q_file.exists():
            shutil.move(str(q_file), str(STAGING_DIR / q_file.name))

        new_reason = f"{row['reasons']} | Released to staging_safe by {user['username']}"
        conn.execute(
            "UPDATE scan_logs SET status = 'APPROVED', reasons = ? WHERE id = ? AND user_id = ?",
            (new_reason, log_id, user["id"]),
        )
        conn.commit()
        updated = dict(
            conn.execute("SELECT * FROM scan_logs WHERE id = ?", (log_id,)).fetchone()
        )
    return updated


@app.delete("/api/quarantine/{log_id}")
def delete_quarantined_file(log_id: int, user: dict = Depends(get_current_user)):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM scan_logs WHERE id = ? AND user_id = ?", (log_id, user["id"])
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Log entry not found")

        q_file = find_quarantined_file(row["sha256"])
        if q_file and q_file.exists():
            q_file.unlink()

        new_reason = f"{row['reasons']} | Quarantined copy permanently deleted"
        conn.execute(
            "UPDATE scan_logs SET status = 'DELETED', reasons = ? WHERE id = ? AND user_id = ?",
            (new_reason, log_id, user["id"]),
        )
        conn.commit()
        updated = dict(
            conn.execute("SELECT * FROM scan_logs WHERE id = ?", (log_id,)).fetchone()
        )
    return updated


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

