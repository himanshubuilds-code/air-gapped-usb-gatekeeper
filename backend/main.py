import asyncio
import csv
import io
import shutil
import sqlite3
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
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

active_connections: list[WebSocket] = []
loop: asyncio.AbstractEventLoop | None = None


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

    for existing_file in WATCH_DIR.iterdir():
        if existing_file.is_file():
            scan_and_route(existing_file)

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
    """Finds a file in quarantine/ matching the first 8 chars of its SHA-256 hash."""
    prefix = f"{sha256[:8]}_"
    for f in QUARANTINE_DIR.iterdir():
        if f.is_file() and f.name.startswith(prefix):
            return f
    return None


@app.get("/api/logs")
def get_logs():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scan_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/stats")
def get_stats():
    with sqlite3.connect(DB_PATH) as conn:
        total = conn.execute("SELECT COUNT(*) FROM scan_logs").fetchone()[0]
        approved = conn.execute(
            "SELECT COUNT(*) FROM scan_logs WHERE status = 'APPROVED'"
        ).fetchone()[0]
        quarantined = conn.execute(
            "SELECT COUNT(*) FROM scan_logs WHERE status = 'QUARANTINED'"
        ).fetchone()[0]
    return {"total": total, "approved": approved, "quarantined": quarantined}


@app.get("/api/export/csv")
def export_audit_csv():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, timestamp, filename, sha256, size_bytes, status, reasons FROM scan_logs ORDER BY id DESC"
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
    filename = f"usb_audit_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/quarantine/{log_id}/release")
def release_quarantined_file(log_id: int):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scan_logs WHERE id = ?", (log_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Log entry not found")

        q_file = find_quarantined_file(row["sha256"])
        if q_file and q_file.exists():
            shutil.move(str(q_file), str(STAGING_DIR / q_file.name))

        new_reason = f"{row['reasons']} | Released to staging_safe by analyst"
        conn.execute(
            "UPDATE scan_logs SET status = 'APPROVED', reasons = ? WHERE id = ?",
            (new_reason, log_id),
        )
        conn.commit()
        updated = dict(
            conn.execute("SELECT * FROM scan_logs WHERE id = ?", (log_id,)).fetchone()
        )
    return updated


@app.delete("/api/quarantine/{log_id}")
def delete_quarantined_file(log_id: int):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scan_logs WHERE id = ?", (log_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Log entry not found")

        q_file = find_quarantined_file(row["sha256"])
        if q_file and q_file.exists():
            q_file.unlink()

        new_reason = f"{row['reasons']} | Quarantined copy permanently deleted"
        conn.execute(
            "UPDATE scan_logs SET status = 'DELETED', reasons = ? WHERE id = ?",
            (new_reason, log_id),
        )
        conn.commit()
        updated = dict(
            conn.execute("SELECT * FROM scan_logs WHERE id = ?", (log_id,)).fetchone()
        )
    return updated


@app.post("/api/scan/upload")
async def upload_and_scan(file: UploadFile = File(...)):
    safe_name = Path(file.filename or "uploaded_file").name
    temp_path = WATCH_DIR / safe_name

    content = await file.read()
    temp_path.write_bytes(content)

    result = scan_and_route(temp_path)
    if not result:
        raise HTTPException(status_code=500, detail="File scan failed")

    await broadcast_event(result)
    return result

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

